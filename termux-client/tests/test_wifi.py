import pathlib
import runpy
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

CLIENT = pathlib.Path(__file__).resolve().parents[1] / "zephyr_wifi.py"
# Deliberately public, synthetic test values, never the deployed board's key.
KEY = bytes(range(32))
PASSPHRASE = "test fixture only"
CIPHER = "PSK-AES128-GCM-SHA256"


def _test_client(passphrase, key_file, *args):
    # Use the real client, supplying a synthetic secret at the prompt seam only.
    bootstrap = "import runpy,sys; p=sys.argv.pop(1); v=sys.argv.pop(1); m=runpy.run_path(p); m['main'].__globals__['secret']=lambda _: v; sys.exit(m['main']())"
    return subprocess.run([sys.executable, "-I", "-c", bootstrap, str(CLIENT), passphrase,
                           *args, "--psk-file", str(key_file)],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=8)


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
                            tls.sendall(b"banner\r\nze")
                            tls.sendall(b"phyr> ")
                            with tls.makefile("rb") as lines:
                                observed.append(lines.readline())
                                tls.sendall(b"pong test-token\r\nzephyr> ")
                                observed.append(lines.readline())
                                tls.sendall(b"ready\r\nzephyr> ")
                except Exception as exc:
                    failures.append(exc)

            worker = threading.Thread(target=server, daemon=True)
            worker.start()
            client = _test_client(PASSPHRASE, self.key, "--host", "127.0.0.1",
                                  "--port", str(listener.getsockname()[1]),
                                  "--command", "board ping test-token", "--command", "board status")
            worker.join(5)
        self.assertFalse(worker.is_alive())
        self.assertEqual(client.returncode, 0, client.stderr)
        self.assertFalse(failures)
        self.assertEqual(observed, ["zephyr-shell", ("TLSv1.2", CIPHER),
                                    b"board ping test-token\n", b"board status\n"])
        self.assertIn(b"pong test-token\r\nzephyr> ready", client.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
