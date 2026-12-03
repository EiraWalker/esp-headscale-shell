import os
from ipaddress import IPv4Address
import pathlib
import runpy
import select
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from types import ModuleType
import unittest
from unittest.mock import Mock, call, patch

CLIENT = pathlib.Path(__file__).resolve().parents[1] / "zephyr_wifi.py"
# Deliberately public, synthetic test values, never the deployed board's key.
KEY = bytes(range(32))
PASSPHRASE = "test fixture only"
CIPHER = "PSK-AES128-GCM-SHA256"


def _test_client(passphrase, key_file, *args, input=None):
    # Use the real client, supplying a synthetic secret at the prompt seam only.
    bootstrap = "import runpy,sys; p=sys.argv.pop(1); v=sys.argv.pop(1); m=runpy.run_path(p); m['main'].__globals__['secret']=lambda _: v; sys.exit(m['main']())"
    return subprocess.run([sys.executable, "-I", "-c", bootstrap, str(CLIENT), passphrase,
                           *args, "--psk-file", str(key_file)],
                          input=input, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=8)


class WiFiTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.key = pathlib.Path(self.tmp.name) / "key.enc"
        client = runpy.run_path(str(CLIENT))
        with patch.dict(client["main"].__globals__, {"secret": Mock(side_effect=[KEY.hex(), PASSPHRASE, PASSPHRASE])}):
            self.assertEqual(client["main"](["--encrypt-psk", str(self.key)]), 0)
        self.assertNotIn(KEY, self.key.read_bytes())
        self.assertNotIn(KEY.hex().encode(), self.key.read_bytes())

    def test_wrong_passphrase_and_tampering_do_not_connect(self):
        wrong = _test_client("wrong test phrase", self.key, "--host", "127.0.0.1")
        self.assertEqual(wrong.returncode, 1)
        self.assertIn(b"key file authentication failed", wrong.stderr)
        ciphertext = bytearray(self.key.read_bytes())
        ciphertext[-1] ^= 1
        self.key.write_bytes(ciphertext)
        tampered = _test_client(PASSPHRASE, self.key, "--host", "127.0.0.1")
        self.assertEqual(tampered.returncode, 1)
        self.assertIn(b"key file authentication failed", tampered.stderr)

    def test_tls_identity_cipher_and_shell_round_trip(self):
        for prompt in (b'zephyr> ', b'esp-idf> '):
            with self.subTest(prompt=prompt):
                self.check_line_mode('--command', 'board ping test-token', '--command', 'board status', prompt=prompt)

    def test_pipe_uses_existing_line_protocol_without_terminal_probe(self):
        self.check_line_mode(input=b'board ping test-token\r\nboard status\n')

    def check_line_mode(self, *args, input=None, prompt=b'zephyr> '):
        other = b'esp-idf> ' if prompt == b'zephyr> ' else b'zephyr> '
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        ctx.set_ciphers(CIPHER)
        observed = []
        failures = []

        def psk(identity):
            observed.append(identity)
            return KEY if identity == "zephyr-shell" else b""

        ctx.set_psk_server_callback(psk)
        with socket.create_server(("127.0.0.1", 0)) as listener:
            listener.settimeout(4)

            def server():
                try:
                    conn, _ = listener.accept()
                    with conn:
                        conn.settimeout(4)
                        with ctx.wrap_socket(conn, server_side=True) as tls:
                            observed.append((tls.version(), tls.cipher()[0]))
                            tls.sendall(b"banner\r\n" + prompt[:3])
                            tls.sendall(prompt[3:])
                            with tls.makefile("rb") as lines:
                                observed.append(lines.readline())
                                tls.sendall(other)
                                tls.sendall(b"\r\npong test-token " + prompt)
                                tls.sendall(b"\r\n" + prompt)
                                observed.append(lines.readline())
                                tls.sendall(b"ready\r\n" + prompt)
                except Exception as exc:
                    failures.append(exc)

            worker = threading.Thread(target=server, daemon=True)
            worker.start()
            client = _test_client(PASSPHRASE, self.key, "--host", "127.0.0.1",
                                  "--port", str(listener.getsockname()[1]), *args, input=input)
            worker.join(5)
        self.assertFalse(worker.is_alive())
        self.assertEqual(client.returncode, 0, client.stderr)
        self.assertFalse(failures)
        self.assertEqual(observed, ["zephyr-shell", ("TLSv1.2", CIPHER),
                                    b"board ping test-token\n", b"board status\n"])
        self.assertEqual(client.stdout, b"banner\r\n" + prompt + other + b"\r\npong test-token " + prompt + b"\r\n"
                         + prompt + b"ready\r\n" + prompt)


@unittest.skipUnless(os.name == 'posix', 'needs POSIX launcher imports')
class KeystoreLauncherTest(unittest.TestCase):
    def test_different_endpoint_does_not_unseal_android_keystore_key(self):
        launch = CLIENT.parents[1] / 'termux-keystore' / 'zephyr-lan.py'
        client = ModuleType('zephyr_wifi')
        client.__dict__.update(runpy.run_path(str(CLIENT)))
        saved_path = sys.path[:]
        saved_umask = os.umask(0o077)
        try:
            with patch.dict(sys.modules, {'zephyr_wifi': client}):
                main = runpy.run_path(str(launch))['main']
            profile = {'host': IPv4Address('192.0.2.4'), 'interface': 'wlan0', 'sealed': b'dummy'}
            with patch.dict(main.__globals__, {'read_profile': Mock(return_value=profile), 'keytool': Mock(),
                                               'live_interface': Mock()}):
                for opts in (['--host', '192.0.2.5'], ['--port', '2324']):
                    with self.subTest(opts=opts), patch.object(sys, 'argv', [str(launch), *opts]), patch('sys.stderr'):
                        self.assertEqual(main(), 1)
                main.__globals__['keytool'].assert_not_called()
                main.__globals__['live_interface'].assert_not_called()
        finally:
            os.umask(saved_umask)
            sys.path[:] = saved_path


class TerminalRelayTest(unittest.TestCase):
    def test_local_escape_cancels_stalled_tls_write(self):
        relay = runpy.run_path(str(CLIENT))['relay_terminal']
        for selectable in (True, False):
            for error in (ssl.SSLWantWriteError, ssl.SSLWantReadError):
                with self.subTest(selectable=selectable, error=error.__name__):
                    self.exercise_stall(relay, selectable, error)

    def test_stalled_write_does_not_accumulate_unbounded_typeahead(self):
        relay = runpy.run_path(str(CLIENT))['relay_terminal']
        tls = Mock()
        tls.gettimeout.return_value = None
        tls.pending.return_value = 0
        tls.send.side_effect = ssl.SSLWantWriteError()
        chunk = b'x' * 4096
        inputs = Mock(side_effect=[chunk] * 17)
        with patch.object(select, 'select', return_value=([], [], [])):
            with self.assertRaisesRegex(ConnectionError, 'terminal input buffer is full'):
                relay(tls, b'', Mock(), poll_input=inputs)
        self.assertEqual(inputs.call_count, 17)  # Reject the first block that exceeds 64 KiB.
        tls.send.assert_called_once_with(chunk)
        tls.settimeout.assert_called_once_with(None)

    def test_tls_retry_preserves_order_and_restores_timeout_on_peer_eof(self):
        relay = runpy.run_path(str(CLIENT))['relay_terminal']
        tls = Mock()
        tls.gettimeout.return_value = 1.25
        tls.pending.return_value = 0
        tls.send.side_effect = [ssl.SSLWantWriteError(), 2, 3, 2]
        tls.recv.return_value = b''
        inputs = Mock(side_effect=[b'first', b'\r\x7f', b'', b'', b''])
        readiness = [([], [], []), *[([], [tls], [])] * 3, ([tls], [], [])]
        with patch.object(select, 'select', side_effect=readiness):
            relay(tls, b'', Mock(), poll_input=inputs)
        self.assertEqual(tls.send.call_args_list, [call(b'first'), call(b'first'), call(b'rst'), call(b'\n\x08')])
        self.assertIs(tls.send.call_args_list[0].args[0], tls.send.call_args_list[1].args[0])
        tls.recv.assert_called_once()
        tls.settimeout.assert_called_once_with(1.25)

    def exercise_stall(self, relay, selectable, error):
        tls = Mock()
        tls.gettimeout.return_value = 1.25
        tls.pending.return_value = 0
        tls.send.side_effect = error()
        fd = 42
        inputs = Mock(side_effect=[b'first\x7f', b'\x1b[200~\x1d\r\x7f\x1b[20',
                                   b'1~after\x1dignored'])
        # The write first becomes writable, then never makes progress. Input
        # must still be watched, and Ctrl+] inside the split paste must not exit.
        def ready(readers, writers, exceptional, timeout):
            if tls.send.called:
                if selectable:
                    self.assertIn(fd, readers, 'stalled TLS write stopped watching stdin')
                else:
                    self.assertIsNotNone(timeout, 'stalled TLS write stopped polling the console')
                return [fd] if selectable else [], [], []
            return [fd] if selectable else [], list(writers), []

        write = Mock()
        with patch.object(select, 'select', side_effect=ready), patch.object(os, 'read', inputs):
            relay(tls, b'unchanged\x7f', write, **({'input_fd': fd} if selectable else {'poll_input': inputs}))
        self.assertEqual(inputs.call_count, 3)
        tls.send.assert_called_once_with(b'first\x08')
        tls.recv.assert_not_called()
        write.assert_called_once_with(b'unchanged\x7f')
        tls.settimeout.assert_called_once_with(1.25)


@unittest.skipUnless(os.name == 'posix' and getattr(ssl, 'HAS_PSK', False), 'needs POSIX PTY and TLS-PSK')
class InteractiveWifiTest(unittest.TestCase):
    def test_native_terminal_negotiates_and_forwards_keys_without_local_editing(self):
        for prompt in (b'zephyr> ', b'esp-idf> '):
            with self.subTest(prompt=prompt):
                self.exercise_terminal('zephyr', prompt)

    def test_backspace_edits_locally_and_preserves_escape_output(self):
        self.exercise_terminal('legacy', b'esp-idf> ')

    def test_default_terminal_reports_old_firmware_and_does_not_enter_line_mode(self):
        for prompt in (b'zephyr> ', b'esp-idf> '):
            with self.subTest(prompt=prompt):
                self.exercise_terminal('mismatch', prompt)

    def test_opt_in_generic_terminal_has_no_probe_and_exits_when_peer_closes(self):
        self.exercise_terminal('raw')

    def exercise_terminal(self, mode, prompt=b'zephyr> '):
        import pty
        import signal
        import termios

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        ctx.set_ciphers(CIPHER)
        ctx.set_psk_server_callback(lambda identity: KEY if identity == 'zephyr-shell' else b'')
        received, errors = [], []
        key_chunks = (b'x\x08\x7f\x1b[A\x1b[D\x1b[3~\t\xe4\xb8\xad\x03\x1b[20',
                      b'0~pasted\r\x1d\x7f\x08\x1b[20', b'1~\x7f\r\x1dignored')
        wire_chunks = (b'x\x08\x08\x1b[A\x1b[D\x1b[3~\t\xe4\xb8\xad\x03\x1b[20',
                       b'0~pasted\r\x1d\x7f\x08\x1b[20', b'1~\x08\n')
        chunk_received = [threading.Event() for _ in wire_chunks]
        native_writes = (b'\x1b[32mnative\x1b[0m> \r\n' + prompt + b'\x1b[?2004h\x1b]0;label\x07\x00\xff\x08\x7fUTF-8: \xe4',
                         b'\xb8\xad\nend\r')
        with (socket.create_server(('127.0.0.1', 0)) as listener,
              tempfile.TemporaryFile() as stderr):
            listener.settimeout(5)
            port = listener.getsockname()[1]
            child, fd = pty.fork()
            if child == 0:
                try:
                    listener.close()
                    os.dup2(stderr.fileno(), 2)
                    os.environ.update(TERM='xterm-256color', INPUTRC='/dev/null')
                    attrs = termios.tcgetattr(0)
                    attrs[6][termios.VERASE] = b'\x7f'
                    termios.tcsetattr(0, termios.TCSANOW, attrs)
                    module = runpy.run_path(str(CLIENT))
                    opts = type('Options', (), dict(host='127.0.0.1', port=port, timeout=.5, command=None,
                                                     mode='zephyr' if mode == 'mismatch' else mode))
                    module['session'](opts, KEY)
                    if termios.tcgetattr(0) != attrs:
                        raise AssertionError('terminal attributes were not restored')
                except BaseException as exc:
                    os.write(2, (str(exc) + '\n').encode())
                    os._exit(1)
                os._exit(0)

            def server():
                try:
                    with listener.accept()[0] as peer:
                        peer.settimeout(5)
                        with ctx.wrap_socket(peer, server_side=True) as tls:
                            if mode != 'raw':
                                tls.sendall(prompt[:3])
                                tls.sendall(prompt[3:])
                            with tls.makefile('rb') as stream:
                                if mode in ('zephyr', 'mismatch'):
                                    received.append(stream.readline())
                                if mode == 'zephyr':
                                    tls.sendall(b'ZEPHYR TER')
                                    tls.sendall(b'MINAL 1\r\n' + native_writes[0])
                                    tls.sendall(native_writes[1])
                                    for expected, event in zip(wire_chunks, chunk_received):
                                        received.append(stream.read(len(expected)))
                                        event.set()
                                elif mode == 'mismatch':
                                    tls.sendall(b'Command not available over TLS; type help\r\n' + prompt[:3])
                                    tls.sendall(prompt[3:])
                                elif mode == 'legacy':
                                    received.append(stream.readline())
                                    tls.sendall(b'\x1b[32mready\x1b[0m\r\n' + prompt)
                                else:
                                    tls.sendall(native_writes[0])
                                    tls.sendall(native_writes[1])
                                    if select.select([tls], [], [], .2)[0]:
                                        errors.append('generic raw client sent unexpected startup data or closed early')
                                    return  # Client must stop even without a keypress.
                            if tls.recv(1):
                                errors.append('unexpected input after EOF')
                except (OSError, ValueError) as exc:
                    errors.append(str(exc))

            def until(marker):
                output = bytearray()
                deadline = time.monotonic() + 6
                while marker not in output:
                    if not select.select([fd], [], [], max(0, deadline - time.monotonic()))[0]:
                        self.fail(f'missing {marker!r} from PTY: {bytes(output)!r}')
                    chunk = os.read(fd, 4096)
                    self.assertTrue(chunk, 'PTY closed early')
                    output.extend(chunk)
                return bytes(output)

            def wait_child(timeout):
                nonlocal child
                deadline = time.monotonic() + timeout
                while True:
                    pid, status = os.waitpid(child, os.WNOHANG)
                    if pid:
                        child = None
                        return status
                    if time.monotonic() >= deadline:
                        self.fail('PTY client did not exit before the deadline')
                    time.sleep(.02)

            worker = threading.Thread(target=server, daemon=True)
            worker.start()
            try:
                if mode in ('zephyr', 'raw'):
                    output = until(b'end\r')
                    self.assertEqual(output, b''.join(native_writes))
                    if mode == 'zephyr':
                        time.sleep(.65)  # Exceed the client's handshake/line I/O timeout.
                        for chunk, event in zip(key_chunks, chunk_received):
                            os.write(fd, chunk)
                            self.assertTrue(event.wait(4), f'board did not receive {chunk!r}')
                elif mode == 'legacy':
                    until(prompt)
                    os.write(fd, b'board statuX\x08sQ\x7f\n')
                    self.assertIn(b'\x1b[32mready\x1b[0m', until(prompt))
                    os.write(fd, b'\x04')
                worker.join(6)
                self.assertFalse(worker.is_alive())
                self.assertEqual(errors, [])
                self.assertEqual(received, {'zephyr': [b':terminal-v1\n', *wire_chunks], 'legacy': [b'board status\n'],
                                            'mismatch': [b':terminal-v1\n'], 'raw': []}[mode])
                status = wait_child(4)
                stderr.seek(0)
                diagnostics = stderr.read()
                if mode == 'mismatch':
                    self.assertIn(b'--mode legacy / --command', diagnostics)
                    self.assertEqual(os.waitstatus_to_exitcode(status), 1)
                else:
                    self.assertEqual(os.waitstatus_to_exitcode(status), 0, diagnostics)
            finally:
                try:
                    if child is not None:
                        try:
                            os.kill(child, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                        wait_child(2)
                finally:
                    os.close(fd)


if __name__ == "__main__":
    unittest.main(verbosity=2)
