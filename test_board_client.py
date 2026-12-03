import importlib
import importlib.util
from pathlib import Path
import queue
import shutil
import socket
import ssl
import sys
import threading
import time
import unittest
from unittest.mock import patch

board = importlib.import_module('zephyr-board')
KEY = bytes(range(32))  # Public loopback fixture value.


class TransportFixtures(unittest.TestCase):
    def test_coalesced_serial_provision_replies(self):
        class Serial:
            def __init__(self):
                self.data = iter([b'PROVISION accepted\r\nBOARD TLS ready 192.0.2.3:2323\r\n'])
            def read(self, size):
                return next(self.data)
        c = Serial()
        pending = bytearray()
        self.assertTrue(board.await_serial(c, rb'PROVISION accepted', .2, pending))
        self.assertEqual(board.await_serial(c, rb'BOARD TLS ready ([0-9.]+):2323', .2, pending)[1], b'192.0.2.3')

    def test_payload_suffix_is_not_prompt(self):
        class Stream:
            def __init__(self, prompt):
                self.data = iter([b'VALUE ' + prompt, b'\r\n' + prompt[:4], prompt[4:], b''])
            def recv(self, size):
                return next(self.data)
        for prompt in (b'zephyr> ', b'esp-idf> '):
            with self.subTest(prompt=prompt):
                self.assertEqual(board.read_prompt(Stream(prompt)), 'VALUE ' + prompt.decode('ascii') + '\r\n')

    @unittest.skipUnless(getattr(ssl, 'HAS_PSK', False), 'needs OpenSSL PSK')
    def test_stored_credentials_are_not_opened_for_a_different_endpoint(self):
        with (patch.object(board, 'PRIVATE') as private, patch.object(board, 'read_credentials') as credentials,
              patch.object(board, 'connect_board') as connect):
            private.__truediv__.return_value.read_text.return_value = '192.0.2.4\n'
            for host, port in [('192.0.2.5', 2323), ('192.0.2.4', 2324), (None, 2324)]:
                with self.subTest(host=host, port=port), self.assertRaisesRegex(ValueError, '--prompt-psk'):
                    board.lan(host, ['help'], port=port)
            credentials.assert_not_called()
            connect.assert_not_called()


@unittest.skipUnless(sys.platform == 'win32' and getattr(ssl, 'HAS_PSK', False)
                     and importlib.util.find_spec('winpty'), 'needs Windows ConPTY, pywinpty and OpenSSL PSK')
class WindowsWifiTerminal(unittest.TestCase):
    def test_native_terminal_negotiates_and_translates_console_keys(self):
        for prompt in (b'zephyr> ', b'esp-idf> '):
            with self.subTest(prompt=prompt):
                self.exercise_terminal('zephyr', prompt)

    @unittest.skipUnless(shutil.which('pwsh'), 'needs PowerShell for the public launcher')
    def test_powershell_generic_tls_prompts_for_separate_psk_and_has_no_probe(self):
        self.exercise_terminal('raw')

    @unittest.skipUnless(shutil.which('pwsh'), 'needs PowerShell for the public launcher')
    def test_powershell_command_keeps_the_line_protocol(self):
        for prompt in (b'zephyr> ', b'esp-idf> '):
            with self.subTest(prompt=prompt):
                self.exercise_terminal('command', prompt)

    def test_legacy_interactive_displays_the_prompt_received_from_the_peer(self):
        self.exercise_terminal('legacy', b'esp-idf> ')

    def test_native_terminal_explains_old_firmware_without_falling_back(self):
        for prompt in (b'zephyr> ', b'esp-idf> '):
            with self.subTest(prompt=prompt):
                self.exercise_terminal('mismatch', prompt)

    def exercise_terminal(self, mode, prompt=b'zephyr> '):
        from winpty import Backend, PtyProcess

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        ctx.set_ciphers('PSK-AES128-GCM-SHA256')
        ctx.set_psk_server_callback(lambda identity: KEY if identity == 'zephyr-shell' else b'')
        with socket.create_server(('127.0.0.1', 0)) as listener:
            listener.settimeout(5)
            port = str(listener.getsockname()[1])
            if mode in ('raw', 'command'):
                args = [shutil.which('pwsh'), '-NoLogo', '-NoProfile', '-File',
                        str(Path(board.__file__).with_name('zephyr-shell.ps1')), 'lan',
                        '-BoardIP', '127.0.0.1', '-TcpPort', port, '-PromptPsk']
                args.extend(['-LanMode', 'raw'] if mode == 'raw' else ['-Command', 'board status'])
            else:
                bootstrap = (
                    "import runpy,sys; entry=sys.argv.pop(1); main=runpy.run_path(entry)['main']; "
                    "ns=main.__globals__; ns['prompt_credentials']=lambda: bytes(range(32)); "
                    "term=ns['WindowsTerminal'](); term._kernel.GetConsoleOutputCP.restype=ns['wintypes'].UINT; "
                    "state=lambda: (term.modes(),term._kernel.GetConsoleOutputCP()); before=state(); "
                    "main(); assert state()==before, (before,state())"
                )
                args = [sys.executable, '-X', 'utf8', '-c', bootstrap, str(Path(board.__file__)), 'lan',
                        '--host', '127.0.0.1', '--port', port, '--prompt-psk']
                if mode == 'legacy':
                    args.extend(['--mode', 'legacy'])
            terminal = PtyProcess.spawn(args, dimensions=(25, 100), backend=Backend.ConPTY)
            self.addCleanup(terminal.close, True)
            changes = queue.Queue()

            def wait_for_exit():
                deadline = time.monotonic() + 4
                # PtyProcess.isalive() marks the wrapper closed on exit,
                # which stops its cleanup from closing the reader sockets.
                while terminal.pty.isalive():
                    if time.monotonic() >= deadline:
                        self.fail('ConPTY client did not exit before the deadline')
                    time.sleep(.02)
                return terminal.exitstatus

            def reader():
                try:
                    while data := terminal.read():
                        changes.put(data)
                except (EOFError, OSError):
                    pass
                finally:
                    changes.put('')

            threading.Thread(target=reader, daemon=True).start()

            def until(marker):
                end = time.monotonic() + 4
                output = ''
                while marker not in output:
                    try:
                        data = changes.get(timeout=max(0, end - time.monotonic()))
                    except queue.Empty:
                        data = ''
                    self.assertTrue(data, f'missing {marker!r} in ConPTY output {output!r}')
                    output += data
                return output

            if mode in ('raw', 'command'):
                until('Endpoint-specific TLS PSK (hex):')
                terminal.write(KEY.hex() + '\r')
            try:
                peer = listener.accept()[0]
            except TimeoutError:
                self.fail(f'client did not connect: {list(changes.queue)!r}')
            with peer:
                peer.settimeout(4)
                with ctx.wrap_socket(peer, server_side=True) as tls, tls.makefile('rb') as stream:
                    if mode == 'command':
                        tls.sendall(prompt)
                        self.assertEqual(stream.readline(), b'board status\n')
                        other = b'esp-idf> ' if prompt == b'zephyr> ' else b'zephyr> '
                        tls.sendall(other)
                        tls.sendall(b'\r\nready\r\n' + prompt)
                        self.assertNotIn(KEY.hex(), until('ready'))
                        self.assertEqual(tls.recv(1), b'')
                        self.assertEqual(wait_for_exit(), 0)
                        return
                    if mode == 'legacy':
                        tls.sendall(prompt)
                        until(prompt.decode('ascii'))
                        terminal.write('board status\r')
                        self.assertEqual(stream.readline(), b'board status\n')
                        tls.sendall(b'ready\r\n' + prompt)
                        self.assertIn('ready', until(prompt.decode('ascii')))
                        terminal.write(':quit\r')
                        self.assertEqual(tls.recv(1), b'')
                        self.assertEqual(wait_for_exit(), 0)
                        return
                    if mode != 'raw':
                        tls.sendall(prompt[:3])
                        tls.sendall(prompt[3:])
                        self.assertEqual(stream.readline(), b':terminal-v1\n')
                    if mode == 'mismatch':
                        tls.sendall(b'Command not available over TLS; type help\r\n' + prompt[:3])
                        tls.sendall(prompt[3:])
                        until('does not support the native TLS terminal')
                        self.assertEqual(tls.recv(1), b'')
                        self.assertEqual(wait_for_exit(), 1)
                        return
                    prefix = b'ZEPHYR TERMINAL 1\r\n' if mode == 'zephyr' else b''
                    tls.sendall(prefix + b'\x1b[32mnative\x1b[0m> ')
                    output = until('native')
                    self.assertNotIn('ZEPHYR TERMINAL 1', output)
                    self.assertNotIn(KEY.hex(), output)
                    self.assertIn('\x1b[32m', output)
                    tls.sendall(b'\r\n' + prompt + b'\xff UTF-8: \xe4')
                    time.sleep(.05)
                    tls.sendall(b'\xb8\xad\r\nnext-line')
                    output = until('next-line')
                    self.assertIn('UTF-8: 中', output)
                    self.assertIn(prompt.decode('ascii'), output)
                    if mode == 'raw':
                        import select
                        self.assertFalse(select.select([tls], [], [], .2)[0], 'unexpected data before user input')
                        tls.close()
                        stream.close()
                        self.assertEqual(wait_for_exit(), 0)
                        return
                    terminal.write('ECHO_TEST\x08\x7f\x1b[A\x1b[D\t中\x03\r')
                    keys = stream.readline()
                    self.assertEqual(keys, b'ECHO_TEST\x08\x08\x1b[A\x1b[D\t\xe4\xb8\xad\x03\n')
                    time.sleep(.1)
                    self.assertNotIn('ECHO_TEST', ''.join(changes.queue))
                    terminal.write('\x1d')
                    self.assertEqual(tls.recv(1), b'')
            self.assertEqual(wait_for_exit(), 0)


if __name__ == '__main__':
    unittest.main()
