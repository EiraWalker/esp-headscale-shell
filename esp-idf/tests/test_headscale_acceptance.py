# SPDX-License-Identifier: Apache-2.0
"""Guard against false positives in the isolated Headscale test runner."""
import ipaddress
from contextlib import ExitStack
import socket
import unittest

import run_esp_emu_headscale as lab


VPN = ipaddress.ip_address('100.70.0.3')
SNAPSHOT = b'''netif wg2 flags=0x5 addr=0x3004664
netif st1 flags=0x7f addr=0x21d4d0a
netif lo0 flags=0x5 addr=0x100007f
listen 23 index=3 addr=0x3004664
listen 80 index=3 addr=0x3004664
listen 2323 index=2 addr=0x21d4d0a
[Inferior 1 (Remote target) detached]
'''
RAW = b'listen 2324 index=3 addr=0x3004664\n'


class TestListenerSnapshot(unittest.TestCase):
    def test_matches_actual_state_at_each_phase(self):
        closed = lab.verify_listener_snapshot(SNAPSHOT, VPN, raw_open=False)
        opened = lab.verify_listener_snapshot(SNAPSHOT + RAW, VPN, raw_open=True)
        self.assertNotIn('2324', closed)
        self.assertEqual(opened['2324'], {'ifname': 'wg2', 'index': 3, 'address': str(VPN)})

    def test_tailnet_address_with_wrong_interface_is_not_isolation(self):
        for index in (b'0', b'2'):
            wrong = RAW.replace(b'index=3', b'index=' + index)
            with self.subTest(index=index), self.assertRaises(AssertionError):
                lab.verify_listener_snapshot(SNAPSHOT + wrong, VPN, raw_open=True)

    def test_checks_for_stale_or_missing_listener(self):
        with self.assertRaises(AssertionError):
            lab.verify_listener_snapshot(SNAPSHOT + RAW, VPN, raw_open=False)
        with self.assertRaises(AssertionError):
            lab.verify_listener_snapshot(SNAPSHOT, VPN, raw_open=True)


class TestRawReplyBoundary(unittest.TestCase):
    def test_extra_final_byte_cannot_hide_in_teardown(self):
        with ExitStack() as sockets:
            sender, receiver = [sockets.enter_context(s) for s in socket.socketpair()]
            sender.sendall(b'msh >\xff')
            self.assertEqual(lab.recv_exact(receiver, 5), b'msh >')
            with self.assertRaisesRegex(AssertionError, 'extra data'):
                lab.require_quiet(receiver, interval=0.02)

    def test_quiet_live_socket_is_not_an_eof(self):
        with ExitStack() as sockets:
            sender, receiver = [sockets.enter_context(s) for s in socket.socketpair()]
            receiver.settimeout(2)
            lab.require_quiet(receiver, interval=0.02)
            self.assertEqual(receiver.gettimeout(), 2)
            sender.shutdown(socket.SHUT_WR)
            with self.assertRaisesRegex(AssertionError, 'closed'):
                lab.require_quiet(receiver, interval=0.02)


if __name__ == '__main__':
    unittest.main()
