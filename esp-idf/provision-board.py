#!/usr/bin/env python3
"""Send local ESP-IDF provisioning frames over native USB; not a network gateway."""
import argparse
import getpass
import importlib.util
from ipaddress import IPv4Address, IPv4Network
import os
from pathlib import Path
import re
import sys
import time
from urllib.parse import urlsplit


CGNAT = IPv4Network('100.64.0.0/10')


def existing_profile(path):
    legacy_source = Path(__file__).resolve().parents[1] / 'zephyr-board.py'
    spec = importlib.util.spec_from_file_location('local_legacy_board', legacy_source)
    if spec is None or spec.loader is None:
        raise ValueError('missing existing Windows provisioning client')
    if os.name != 'nt' or path.name != 'lan-credentials.dpapi' or not path.is_file():
        raise ValueError('select an existing Windows lan-credentials.dpapi to reuse it')
    legacy = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(legacy)
    setattr(legacy, 'PRIVATE', path.resolve().parent)
    saved = legacy.read_credentials()
    return saved['ssid'], saved['password'], bytes.fromhex(saved['psk'])


def wifi_frame(ssid, password, psk):
    ssid, password = ssid.encode(), password.encode('ascii')
    if not 1 <= len(ssid) <= 32 or not 8 <= len(password) <= 63 or len(psk) != 32:
        raise ValueError('invalid Wi-Fi profile lengths')
    return bytes([len(ssid), len(password)]) + ssid + password + psk


def tail_frame(url, peer, auth_key):
    p = urlsplit(url)
    if (not url.startswith('https://') or not p.hostname or p.username or p.password or p.path or
            p.query or p.fragment or not re.fullmatch(r'https://[A-Za-z0-9.-]+(?::[0-9]{1,5})?', url) or
            (p.port is not None and p.port < 1)):
        raise ValueError('expected an HTTPS control URL with hostname and optional port, without a path')
    url_bytes, key = url.encode('ascii'), auth_key.encode('ascii')
    if len(url_bytes) > 63 or len(key) > 95 or any(c < 33 or c > 126 for c in key):
        raise ValueError('invalid control URL / enrollment key lengths or characters')
    peer = IPv4Address(peer)
    if peer not in CGNAT:
        raise ValueError('allowed client must have a Tailnet IPv4 in 100.64.0.0/10')
    return bytes([len(url_bytes), len(key)]) + url_bytes + key + peer.packed


def msh_frame(address, address_type, allow_unsecured=False):
    if address_type not in ('public','random') or not re.fullmatch(r'(?:[A-Fa-f0-9]{2}:){5}[A-Fa-f0-9]{2}',address):
        raise ValueError('expected an explicit BLE address and address type')
    addr = bytes.fromhex(address.replace(':',''))
    if addr in (bytes(6), bytes([255])*6):
        raise ValueError('invalid BLE peer address')
    return bytes((address_type == 'random',allow_unsecured)) + addr


def wait_for(port, needle, timeout, data, alternatives=()):
    until = time.monotonic() + timeout
    while time.monotonic() < until:
        if match := re.search(needle, data):
            result = match[1].decode('ascii') if match.groups() else None
            del data[:match.end()]
            return result
        if any(token in data for token in alternatives):
            raise RuntimeError('board refused the frame; restart or retry via native USB')
        if len(data) > 8192:
            del data[:-4096]
        data.extend(port.read(1024))
    raise TimeoutError('board did not reply on native USB (no input bytes were printed)')


def exchange(port, command, marker, frame):
    pending = bytearray()
    port.reset_input_buffer()
    port.write(b'\x03\rboard ' + command + b'\r')
    wait_for(port, marker + b' READY', 6, pending, (marker + b' already accepted',))
    port.write(frame.hex().encode('ascii') + b'\r')
    wait_for(port, marker + b' accepted', 8, pending, (marker + b' rejected',))
    return pending


def main():
    common = argparse.ArgumentParser()
    common.add_argument('--port', required=True, help='positively identified ESP32-S3 native USB port')
    modes = common.add_subparsers(dest='mode', required=True)
    wifi = modes.add_parser('wifi')
    wifi.add_argument('--ssid', default='xiangyu804')
    wifi.add_argument('--existing-profile', type=Path)
    tail = modes.add_parser('tailnet')
    tail.add_argument('--login-server', required=True)
    tail.add_argument('--allow-peer', required=True)
    msh = modes.add_parser('msh', help='explicitly arm the DX32-PM1AT for a single raw MSH session')
    msh.add_argument('--address', required=True, help='positively identified DX32-PM1AT BLE address')
    msh.add_argument('--address-type', choices=['public','random'], required=True)
    msh.add_argument('--allow-unsecured-ble', action='store_true',
                     help='explicitly permit an unauthenticated local radio hop for this session only')
    args = common.parse_args()
    if not sys.stdin.isatty():
        raise RuntimeError('use an interactive terminal; secret input from pipes is disabled')
    if args.mode == 'wifi':
        if args.existing_profile:
            ssid, password, psk = existing_profile(args.existing_profile)
            if ssid != args.ssid:
                raise ValueError('saved SSID differs from the selected SSID')
        else:
            ssid, password = args.ssid, getpass.getpass('Wi-Fi password: ')
            psk = bytes.fromhex(getpass.getpass('Existing independent 32-byte LAN shell PSK (hex): '))
        frame = wifi_frame(ssid,password,psk)
    elif args.mode == 'tailnet':
        frame = tail_frame(args.login_server,args.allow_peer,
                           getpass.getpass('Headscale auth key (empty for existing node identity): '))
    else:
        frame = msh_frame(args.address,args.address_type,args.allow_unsecured_ble)
    import serial
    with serial.Serial(port=None,baudrate=115200,timeout=.2,write_timeout=3) as port:
        port.dtr = port.rts = False
        port.port = args.port
        port.open()
        if args.mode == 'wifi':
            pending = exchange(port,b'provision',b'PROVISION',frame)
            address = wait_for(port,rb'BOARD TLS ready (\d+\.\d+\.\d+\.\d+):2323',60,pending)
            print(f'Board Wi-Fi at {address}; authenticated LAN shell port 2323')
        elif args.mode == 'tailnet':
            exchange(port,b'tailnet',b'TAILNET',frame)
            print('Tailnet configuration accepted in RAM (enrollment not yet verified).')
        else:
            exchange(port,b'msh',b'MSH',frame)
            print('MSH session arm accepted (BLE link and MSH prompt not yet verified).')


if __name__ == '__main__':
    try:
        main()
    except (ValueError, RuntimeError, TimeoutError, OSError) as exc:
        # Do not print parser exception messages; they may quote malformed secret input.
        print(f'USB provisioning stopped ({type(exc).__name__}); check the selected port and input format.',
              file=sys.stderr)
        raise SystemExit(1) from None
