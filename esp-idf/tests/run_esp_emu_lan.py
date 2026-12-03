#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Run the production image in Espressif's emulator with a disposable Wi-Fi PSK."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import socket
import ssl
import subprocess
import time

from test_lan_wire import KEY, probe


SSID = 'xiangyu804'  # Same application policy, emulated AP only.
PASSWORD = 'emulator-wifi-not-a-secret'
SUBNET = '10.77.29.0/24'
GUEST = '10.77.29.2'
READY = f'BOARD TLS ready {GUEST}:2323'.encode()
FATAL = re.compile(rb'assert failed|(?:Guru Meditation|watchdog got triggered)|E \(\d+\) (?:panic|board-network)', re.I)


def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def wait_marker(emu, serial, marker):
    end = time.monotonic() + 35
    while marker not in (output := serial.read_bytes()):
        if emu.poll() is not None or FATAL.search(output) or time.monotonic() >= end:
            raise RuntimeError(f'no {marker!r} reply; see {serial}')
        time.sleep(0.1)
    return output


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--emu', type=Path, required=True)
    ap.add_argument('--image', type=Path, required=True, help='merged whole-flash image')
    ap.add_argument('--elf', type=Path, required=True, help='exact, unstripped application ELF')
    ap.add_argument('--out', type=Path, required=True, help='new evidence directory')
    args = ap.parse_args()
    if not __debug__ or not getattr(ssl, 'HAS_PSK', False):
        ap.error('Python 3.13+ with TLS-PSK and enabled assertions is required')
    paths = {name: getattr(args, name).resolve(strict=True) for name in ('emu', 'image', 'elf')}
    args.out.mkdir(parents=True, exist_ok=False)
    inputs = {name: digest(path) for name, path in paths.items()}
    entry = Path(__file__).resolve().parents[1] / 'provision-board.py'
    spec = importlib.util.spec_from_file_location('provision_fixture', entry)
    assert spec is not None and spec.loader is not None
    provisioning = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(provisioning)
    frame = provisioning.wifi_frame(SSID, PASSWORD, KEY).hex()
    with socket.socket() as reserve:
        reserve.bind(('127.0.0.1', 0))
        port = reserve.getsockname()[1]
    command = [str(paths['emu']), '--chip', 'esp32s3', '--firmware', str(paths['image']),
               '--elf', str(paths['elf']), '--console', 'auto', '--net',
               f'user,restrict=yes,net={SUBNET},hostfwd=tcp:127.0.0.1:{port}-:2323',
               '--wifi-ssid', SSID, '--wifi-auth', 'wpa2-psk', '--wifi-password', PASSWORD]
    serial = args.out / 'emulator.log'
    with serial.open('wb') as log, subprocess.Popen(command, stdin=subprocess.PIPE,
                                                    stdout=log, stderr=subprocess.STDOUT) as emu:
        try:
            assert emu.stdin is not None
            wait_marker(emu, serial, b'esp-idf> ')
            emu.stdin.write(b'board provision\n')
            emu.stdin.flush()
            wait_marker(emu, serial, b'PROVISION READY')
            # Feed the emulated USB FIFO in separate packets. Injection of a
            # full 141-byte frame at once never reached the parser's newline.
            wire = frame.encode() + b'\n'
            for i in range(0, len(wire), 16):
                emu.stdin.write(wire[i:i + 16])
                emu.stdin.flush()
                time.sleep(0.12)
            output = wait_marker(emu, serial, READY)
            assert b'PROVISION accepted; credentials volatile' in output
            assert b'BLE: 7 functions intercepted' in output
            assert b'restrict=true' in output
            assert frame.encode() not in output, 'USB frame was echoed'
            probe(('127.0.0.1', port))
            assert not FATAL.search(serial.read_bytes()) and emu.poll() is None
        finally:
            if emu.poll() is None:
                emu.terminate()
                try:
                    emu.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    emu.kill()
                    emu.wait(timeout=5)
    with socket.socket() as closed:
        closed.settimeout(1)
        assert closed.connect_ex(('127.0.0.1', port)) != 0, 'emulator forward survived cleanup'
    assert inputs == {name: digest(path) for name, path in paths.items()}
    (args.out / 'summary.json').write_text(json.dumps({
        'result': 'PASS', 'guest': GUEST, 'input_sha256': inputs,
        'emulator_log_sha256': digest(serial),
        'coverage': 'ESP32-S3 image, USB provisioning, virtual WPA/DHCP, mbed TLS shell; no Headscale or physical radio',
    }, indent=2) + '\n', encoding='utf-8')
    print(f'ESP32-S3 ESP-IDF LAN acceptance PASS: {serial}')


if __name__ == '__main__':
    main()
