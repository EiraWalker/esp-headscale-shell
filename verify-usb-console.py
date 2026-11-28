"""Windows USB console regression: pywinpty + pyte; no physical serial port needed."""
import queue
from pathlib import Path
import shutil
import socket
import threading
import time
import unittest

import pyte
from winpty import Backend, PtyProcess

ROOT = Path(__file__).resolve().parent


class ConsoleRendering(unittest.TestCase):
    def test_backspace_and_line_endings_render_in_conpty(self):
        screen = pyte.Screen(100, 30)
        decoder = pyte.Stream(screen)
        changes = queue.Queue()
        with socket.create_server(('127.0.0.1', 0)) as server:
            server.settimeout(10)
            port = server.getsockname()[1]
            terminal = PtyProcess.spawn([
                shutil.which('pwsh') or 'pwsh', '-NoLogo', '-NoProfile', '-File',
                str(ROOT / 'zephyr-shell.ps1'), 'usb', '-Port', f'socket://127.0.0.1:{port}',
                '-Baud', '57600',
            ], dimensions=(30, 100), backend=Backend.ConPTY)
            self.addCleanup(terminal.close, True)

            def reader():
                try:
                    while data := terminal.read():
                        changes.put(data)
                except (EOFError, OSError):
                    pass
                finally:
                    changes.put(None)

            threading.Thread(target=reader, daemon=True).start()

            def rows():
                return [row.rstrip() for row in screen.display]

            def shows(expect):
                end = time.monotonic() + 5
                while not expect(rows()):
                    remain = end - time.monotonic()
                    if remain <= 0:
                        break
                    try:
                        data = changes.get(timeout=remain)
                    except queue.Empty:
                        break
                    if data is None:
                        break
                    decoder.feed(data)
                self.assertTrue(expect(rows()), f'Unexpected rendered screen: {rows()!r}')

            with server.accept()[0] as board:
                board.settimeout(5)
                shows(lambda view: any('Miniterm on' in row and '57600' in row for row in view))
                board.settimeout(.25)
                with self.assertRaises(TimeoutError):
                    board.recv(1)  # Opening the terminal does not inject Enter.
                board.settimeout(5)
                board.sendall(b'\r\nzephyr> ')
                shows(lambda view: 'zephyr>' in view)
                terminal.write('bix')
                pending = b''
                while len(pending) < 3:
                    chunk = board.recv(3 - len(pending))
                    self.assertTrue(chunk, 'Serial fixture closed before three keys arrived')
                    pending += chunk
                self.assertEqual(pending, b'bix')
                board.sendall(b'bix')
                shows(lambda view: 'zephyr> bix' in view)
                terminal.write('\x7f')
                self.assertIn(board.recv(1), (b'\x08', b'\x7f'))
                board.sendall(b'\x1b[1D\x1b[J')
                shows(lambda view: 'zephyr> bi' in view)
                self.assertFalse(any('␛' in row for row in rows()))
                terminal.write('\r')
                self.assertEqual(board.recv(1), b'\n')
                for key in ('\t', '\x1b[A', '\x1b[D'):
                    terminal.write(key)
                    expected = key.encode('ascii')
                    actual = bytearray()
                    while len(actual) < len(expected):
                        data = board.recv(len(expected) - len(actual))
                        self.assertTrue(data, 'Serial fixture closed before the key arrived')
                        actual.extend(data)
                    self.assertEqual(actual, expected)
                board.sendall(b'\r\nfirst row\r\nsecond row\r\n')
                shows(lambda view: 'second row' in view)
                self.assertEqual(rows().index('second row'), rows().index('first row') + 1)
                sample = 'UTF-8: 中'.encode()
                board.sendall(sample[:-1])
                time.sleep(.15)
                board.sendall(sample[-1:])
                shows(lambda view: 'UTF-8: 中' in view)
                terminal.write('\x1d')
                shows(lambda view: any('--- exit ---' in row for row in view))


if __name__ == '__main__':
    unittest.main(verbosity=2)
