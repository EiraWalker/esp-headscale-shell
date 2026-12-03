#!/usr/bin/env python3
"""Run one native ESP-IDF simulator against an explicitly selected HTTPS controller."""
import argparse
from contextlib import ExitStack
import fcntl
import getpass
import importlib.util
from ipaddress import IPv4Address
import os
from pathlib import Path
import re
import secrets
import select
import shutil
import subprocess
import sys
import time
import warnings

from run_esp_emu_lan import FATAL, KEY, PASSWORD, READY, SSID, SUBNET, digest
from run_esp_emu_headscale import feed

PROMPT = b'esp-idf> '
ADDRESS = re.compile(rb'BOARD TAILNET address ([\d.]+)\r?\n')
LISTEN = b'Tailnet Telnet/HTTP listeners ready'


class Console:
    """Keep bootstrap output in memory: even an unexpected key echo is never persisted."""
    def __init__(self, proc):
        self.proc = proc
        self.out = proc.stdout
        assert self.out is not None
        self.pending = b''

    def read(self, seconds):
        if not select.select([self.out], [], [], seconds)[0]:
            return None
        chunk = os.read(self.out.fileno(), 4096)
        if not chunk:
            raise EOFError('emulator console closed')
        return chunk

    def wait(self, needle, label, timeout=35):
        deadline = time.monotonic() + timeout
        while (left := deadline - time.monotonic()) > 0:
            if FATAL.search(self.pending):
                raise RuntimeError(f'firmware error while waiting for {label}')
            if b'Registration was refused by the control plane' in self.pending:
                raise RuntimeError('Headscale refused registration (check node identity or key validity)')
            if match := needle.search(self.pending):
                prefix = self.pending[:match.end()]
                self.pending = self.pending[match.end():]
                return match, prefix
            if chunk := self.read(min(left, 0.5)):
                self.pending = (self.pending + chunk)[-65536:]
        raise RuntimeError(f'timed out waiting for {label}')

    def literal(self, needle, label, timeout=35):
        return self.wait(re.compile(re.escape(needle)), label, timeout)[1]


def read_key(from_stdin, reuse):
    if reuse:
        return ''
    if from_stdin:
        key = sys.stdin.readline(128).rstrip('\r\n')
    else:
        if not sys.stdin.isatty():
            raise ValueError('run from an interactive WSL terminal for a masked key prompt')
        with warnings.catch_warnings():
            warnings.simplefilter('error', getpass.GetPassWarning)
            key = getpass.getpass('Headscale pre-auth key (hidden): ')
    if not re.fullmatch(r'hskey-auth-[A-Za-z0-9_-]{1,84}', key):
        raise ValueError('expected a Headscale pre-auth key')
    return key


def run(args, board):
    os.umask(0o077)
    args.state.mkdir(mode=0o700, parents=True, exist_ok=True)
    if args.state.is_symlink() or args.state.stat().st_mode & 0o077 or args.state.stat().st_uid != os.getuid():
        raise ValueError('use a private, user-owned Linux state directory (mode 0700)')
    flash = args.state / 'flash.bin'
    config = args.state / 'emulator.json'
    with ExitStack() as stack:
        lock = stack.enter_context((args.state / 'lock').open('a'))
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError('this simulator already has an active session') from None
        controller = args.state / 'controller'
        enrolled = args.state / 'enrolled'
        if controller.is_file() and controller.read_text(encoding='ascii').strip() != args.login_server:
            raise ValueError('saved enrollment belongs to a different controller')
        if args.reuse and not (controller.is_file() and flash.is_file()):
            raise ValueError('no saved simulator flash for this controller; start without --reuse first')
        if enrolled.is_file() and not args.reuse:
            raise ValueError('already enrolled; use --reuse to avoid consuming a new key')
        identity = args.state / 'image.sha256'
        image_hash = digest(args.image)
        if flash.exists() and (not identity.is_file() or identity.read_text(encoding='ascii').strip() != image_hash):
            raise ValueError('saved flash does not match the current build; preserve it and use separate state for a new image')
        if not flash.exists():
            shutil.copyfile(args.image, flash)
            identity.write_text(f'{image_hash}\n', encoding='ascii')
        config.write_text('{"autoupdate":false}\n', encoding='ascii')
        key = read_key(args.key_stdin, args.reuse)
        frame = board.tail_frame(args.login_server, args.allow_peer, key).hex().encode()
        controller.write_text(f'{args.login_server}\n', encoding='ascii')
        stop_nonce = f'exit-{secrets.token_hex(10)}'
        pong = f'PONG {stop_nonce}'.encode()
        cmd = [str(args.emu), '--chip', 'esp32s3', '--firmware', str(flash),
               '--elf', str(args.elf), '--config', str(config), '--console', 'auto',
               '--net', f'user,net={SUBNET}', '--wifi-ssid', SSID, '--wifi-auth', 'wpa2-psk',
               '--wifi-password', PASSWORD, '--save-state', '--exit-on', pong.decode()]
        proc = stack.enter_context(subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                                   stderr=subprocess.STDOUT, start_new_session=True))
        console = Console(proc)
        try:
            console.literal(PROMPT, 'ESP-IDF prompt')
            print('Virtual USB: esp-idf>', flush=True)
            feed(proc, b'board provision\n')
            console.literal(b'PROVISION READY', 'Wi-Fi provisioning')
            feed(proc, board.wifi_frame(SSID, PASSWORD, KEY).hex().encode() + b'\n')
            console.literal(READY, 'virtual WPA2/DHCP')
            print('Virtual Wi-Fi connected.', flush=True)
            feed(proc, b'board tailnet\n')
            console.literal(b'TAILNET READY', 'Tailnet provisioning')
            feed(proc, frame + b'\n')
            output = console.literal(b'TAILNET accepted; credentials volatile', 'Tailnet provisioning acknowledgement')
            match, more = console.wait(ADDRESS, 'verified HTTPS enrollment', 85)
            bootstrap = output + more
            if (key and key.encode() in bootstrap) or frame in bootstrap:
                raise RuntimeError('unexpected credential echo (not displayed or saved)')
            ready = LISTEN in bootstrap + console.pending
            redactions = (key.encode(), frame)
            del key, frame, output, more, bootstrap
            address = IPv4Address(match[1].decode('ascii'))
            if address not in board.CGNAT:
                raise RuntimeError('controller did not assign a Tailnet IPv4')
            print(f'Tailnet address: {address} (allowed peer {args.allow_peer})', flush=True)
            if ready:
                print('Tailnet listeners reported ready; remote ACL and connection not tested.', flush=True)
            if not args.check:
                bootstrap_ping = f'ready-{secrets.token_hex(8)}'.encode()
                feed(proc, b'board ping ' + bootstrap_ping + b'\n')
                console.literal(b'\r\nPONG ' + bootstrap_ping + b'\r\n' + PROMPT,
                                'initial USB command reply')
                print('Virtual USB console: type a command, or :quit to save and stop.', flush=True)
                try:
                    while (line := input('esp-idf> ')) != ':quit':
                        command = line.encode()
                        if len(command) > 191 or any(c < 32 or c == 127 for c in command):
                            print('Enter a single printable command of at most 191 bytes.')
                            continue
                        feed(proc, command + b'\n')
                        reply = console.literal(b'\r\n' + PROMPT, 'USB command reply')
                        for secret in redactions:
                            if secret:
                                reply = reply.replace(secret, b'[redacted]')
                        print(reply[:-len(PROMPT)].decode(errors='replace').strip('\r\n'))
                except (EOFError, KeyboardInterrupt):
                    print()
            feed(proc, f'board ping {stop_nonce}\n'.encode())
            # esp-emu's exit marker is on actual UART output, not host input.
            console.literal(pong, 'native USB PONG', 8)
            if proc.wait(timeout=10) != 0:
                raise RuntimeError('could not confirm clean emulator exit')
            enrolled.write_text(f'{address}\n', encoding='ascii')
            print('Virtual USB PONG verified; private simulator flash saved.', flush=True)
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ('emu', 'image', 'elf', 'state'):
        parser.add_argument(f'--{flag}', type=Path, required=True)
    parser.add_argument('--login-server', required=True)
    parser.add_argument('--allow-peer', required=True)
    parser.add_argument('--check', action='store_true', help='enroll, verify virtual USB, save and exit')
    key = parser.add_mutually_exclusive_group()
    key.add_argument('--reuse', action='store_true', help='reconnect using saved enrollment, without a key')
    key.add_argument('--key-stdin', action='store_true', help='read one secret line from a private pipe; requires --check')
    args = parser.parse_args()
    if args.key_stdin and (not args.check or sys.stdin.isatty()):
        parser.error('--key-stdin requires --check and a private input pipe')
    source = Path(__file__).resolve().parents[1] / 'provision-board.py'
    spec = importlib.util.spec_from_file_location('board_provision', source)
    assert spec is not None and spec.loader is not None
    board = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(board)
    try:
        run(args, board)
    except (EOFError, OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as exc:
        parser.exit(1, f'Simulator: {exc}\n')
    except KeyboardInterrupt:
        parser.exit(130, 'Simulator stopped before enrollment completed.\n')


if __name__ == '__main__':
    main()
