import importlib
import unittest

board = importlib.import_module('zephyr-board')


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
            def __init__(self):
                self.data = iter([b'VALUE zephyr> ', b'\r\nzeph', b'yr> '])
            def recv(self, size):
                return next(self.data)
        self.assertEqual(board.read_prompt(Stream()), 'VALUE zephyr> \r\n')


if __name__ == '__main__':
    unittest.main()
