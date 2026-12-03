import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location('provision_tool', Path(__file__).resolve().parents[1] / 'provision-board.py')
assert spec is not None and spec.loader is not None
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


class FixturePort:
    def __init__(self, chunks):
        self.sent = []
        self.chunks = iter(chunks)

    def reset_input_buffer(self):
        pass

    def write(self, data):
        self.sent.append(data)

    def read(self, size):
        return next(self.chunks)


class TestProvision(unittest.TestCase):
    def test_preserves_existing_wifi_wire_frame(self):
        self.assertEqual(mod.wifi_frame('xiangyu804', 'testonly', bytes(32)),
                         bytes((10, 8)) + b'xiangyu804testonly' + bytes(32))

    def test_tailnet_fixture_and_auth_key_absence(self):
        url = b'https://headscale.example.test:443'
        self.assertEqual(mod.tail_frame(url.decode(), '100.70.0.2', ''),
                         bytes((len(url), 0)) + url + bytes((100, 70, 0, 2)))
        for url, peer in (('http://x.test','100.70.0.2'),('https://x.test/','100.70.0.2'),
                          ('https://x.test:99999','100.70.0.2'),('https://x.test','192.168.1.2')):
            with self.subTest(url=url,peer=peer), self.assertRaises(ValueError):
                mod.tail_frame(url,peer,'fixture-only')

    def test_serial_fragments_and_coalesced_readiness(self):
        port = FixturePort([b'esp-idf> PROVISION RE', b'ADY\r\n',
                            b'PROVISION accepted\r\nBOARD TLS ready 192.0.2.1:2323\r\n'])
        pending = mod.exchange(port,b'provision',b'PROVISION',b'\x00\x01')
        self.assertEqual(mod.wait_for(port,rb'BOARD TLS ready ([0-9.]+):2323',1,pending),'192.0.2.1')
        self.assertEqual(port.sent,[b'\x03\rboard provision\r',b'0001\r'])

    def test_explicit_dx32_identity_and_secure_default(self):
        mac = 'C2:89:67:45:23:01'
        self.assertEqual(mod.msh_frame(mac, 'random'), bytes.fromhex('0100c28967452301'))
        self.assertEqual(mod.msh_frame(mac, 'public', True), bytes.fromhex('0001c28967452301'))
        for address in ('DX32-PM1AT(BLE)', '0023456789ab', '00:00:00:00:00:00', 'FF:FF:FF:FF:FF:FF'):
            with self.subTest(address=address), self.assertRaises(ValueError):
                mod.msh_frame(address, 'public')


if __name__ == '__main__':
    unittest.main()
