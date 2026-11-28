"""Verify shared Zephyr state between a verified Android Termux Wi-Fi client and COM3."""
import argparse
import importlib
from ipaddress import IPv4Address, IPv4Interface
import json
import re
import secrets
import shlex
import subprocess

from serial.tools.list_ports import comports

TARGETS = {'phone': ('100.90.66.4:27184', 'B6RC955DKNK7XCMF'),
           'tablet': ('100.90.66.5:27184', '2c692995')}
BOARD_USB = (0x303A, 0x1001, '1C:29:04:2F:2E:48')
REMOTE = '''
import json, sys
from types import SimpleNamespace
sys.path.insert(0, '/data/data/com.termux/files/usr/share/zephyr-termux')
import zephyr_wifi as client
key = sys.stdin.buffer.read(32)
if len(key) != 32:
    raise SystemExit('No complete ephemeral test credential')
client.session(SimpleNamespace(host=sys.argv[1], port=2323, timeout=6,
    lan_interface=sys.argv[2:4], command=json.loads(sys.argv[4])), key)
'''


def require(condition, reason):
    if not condition:
        raise SystemExit(reason)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('target', choices=TARGETS)
    p.add_argument('lan_source', type=IPv4Interface, help='current Android wlan0 address and prefix')
    args = p.parse_args()
    board = importlib.import_module('zephyr-board')
    transport, expected_serial = TARGETS[args.target]
    adb = ['adb', '-s', transport, 'shell', '-T']
    identity = subprocess.check_output(adb + ['getprop ro.serialno'], timeout=7)
    require(identity.decode('ascii').splitlines() == [expected_serial], 'Wrong Android device')
    paths = [p.device for p in comports() if (p.vid, p.pid, p.serial_number) == BOARD_USB]
    require(paths == ['COM3'], 'The verified board is not connected at COM3')
    pending = bytearray()
    probe_id = secrets.token_hex(5)
    value_pattern = rb'(?m)^VALUE ([^\r\n]*)\r*\n'

    def usb(port, command, pattern):
        port.write(command.encode('ascii') + b'\r')
        return board.await_serial(port, pattern, 4, pending)[1].decode('ascii')

    def android(host, commands):
        argv = ['/data/data/com.termux/files/usr/bin/python3', '-B', '-c', REMOTE,
                str(host), 'wlan0', str(args.lan_source), json.dumps(commands)]
        command = 'run-as com.termux ' + shlex.join(argv)
        result = subprocess.run(adb + [command], input=key, capture_output=True, timeout=18)
        if result.returncode:
            raise SystemExit(f'Android TLS shell failed (exit {result.returncode}); no credential printed')
        return result.stdout

    with board.open_serial('COM3') as port:
        port.write(b'\x03\r')
        host = IPv4Address(usb(port, 'board status',
            rb'(?m)^BOARD Zephyr [0-9.]+ uptime_ms=[0-9]+ ip=([0-9.]+) net_error=0\r*\n'))
        require(not host.is_unspecified and host in args.lan_source.network and host != args.lan_source.ip,
                'Board is not configured on the Android Wi-Fi subnet')
        key = bytes.fromhex(board.read_credentials()['psk'])
        prior = usb(port, 'board get', value_pattern)
        require(re.fullmatch(r'[A-Za-z0-9._ -]{1,63}', prior), 'Existing value cannot be replayed safely')
        usb_value = f'usb {probe_id}'
        wlan_value = f'android {probe_id}'
        ping = android(host, [f'board ping {probe_id}'])
        require(re.search(rb'(?m)^PONG ' + probe_id.encode('ascii') + rb'\r*\n', ping),
                'Missing independently generated Android ping reply')
        try:
            require(usb(port, f'board set "{usb_value}"', value_pattern) == usb_value, 'USB write not acknowledged')
            reply = android(host, ['board get', f'board set "{wlan_value}"'])
            require(re.findall(value_pattern, reply) == [usb_value.encode('ascii'), wlan_value.encode('ascii')],
                    'Android did not read the USB value and acknowledge its own write')
            require(usb(port, 'board get', value_pattern) == wlan_value, 'USB did not see the Wi-Fi write')
            print(f'PASS: {args.target} Termux Wi-Fi and Windows COM3 exchanged shared Zephyr state', flush=True)
        finally:
            require(usb(port, f'board set "{prior}"', value_pattern) == prior, 'Original value not restored')
            print('PASS: original value restored', flush=True)


if __name__ == '__main__':
    main()
