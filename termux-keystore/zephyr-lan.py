#!/data/data/com.termux/files/usr/bin/python3
"""Open the configured Zephyr Wi-Fi shell using a device-local encrypted PSK."""
import argparse
import base64
import fcntl
import hmac
from ipaddress import IPv4Address, IPv4Interface
import json
import os
from pathlib import Path
import re
import socket
import stat
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace

LIB = Path.home() / '.local/lib/zephyr-lan'
CONFIG = Path.home() / '.config/zephyr-lan'
PROFILE = CONFIG / 'profile.json'
CLIENT_PATH = '/data/data/com.termux/files/usr/share/zephyr-termux'
sys.path.insert(0, CLIENT_PATH)
import zephyr_wifi


def private_dir(path, *, exact=True):
    item = path.lstat()
    if (not stat.S_ISDIR(item.st_mode) or item.st_uid != os.getuid()
            or (exact and stat.S_IMODE(item.st_mode) != 0o700)):
        raise ValueError(f'unsafe directory: {path.name}')


def read_private(path, mode, max_bytes):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or stat.S_IMODE(info.st_mode) != mode or not 0 < info.st_size <= max_bytes):
            raise ValueError(f'unsafe file: {path.name}')
        return stream.read(max_bytes + 1)


def keytool(operation, payload):
    private_dir(LIB)
    jar = LIB / 'zephyr-lan-key.jar'
    read_private(jar, 0o400, 131072)
    env = os.environ.copy()
    env.update(CLASSPATH=str(jar))
    env.pop('LD_PRELOAD', None)
    env.pop('LD_LIBRARY_PATH', None)
    run = subprocess.run(['/system/bin/app_process', '-Xnoimage-dex2oat', '/', 'ZephyrLanKey', operation],
                         input=payload, capture_output=True, env=env, timeout=10)
    want = 60 if operation == 'seal' else 32
    if run.returncode != 0 or len(run.stdout) != want:
        raise ValueError('AndroidKeyStore operation failed; unlock Android or reinstall the matching helper')
    return run.stdout


def live_interface(name, peer):
    if not re.fullmatch(r'[A-Za-z0-9_.-]{1,15}', name):
        raise ValueError('invalid LAN interface')
    request = struct.pack('256s', name.encode('ascii'))
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        addr = socket.inet_ntoa(fcntl.ioctl(sock, 0x8915, request)[20:24])
        mask = socket.inet_ntoa(fcntl.ioctl(sock, 0x891B, request)[20:24])
    source = IPv4Interface(f'{addr}/{mask}')
    if peer not in source.network or peer == source.ip or peer.is_multicast or peer.is_unspecified:
        raise ValueError('board and interface are not distinct usable peers on the current local subnet')
    return (name, str(source))


def read_profile():
    private_dir(CONFIG)
    profile = json.loads(read_private(PROFILE, 0o600, 512))
    if (not isinstance(profile, dict) or set(profile) != {'version', 'host', 'interface', 'sealed'}
            or type(profile['version']) is not int or profile['version'] != 1
            or not all(isinstance(profile[k], str) for k in ('host', 'interface', 'sealed'))
            or not re.fullmatch(r'[A-Za-z0-9+/]{80}', profile['sealed'])):
        raise ValueError('invalid private Zephyr profile')
    profile['host'] = IPv4Address(profile['host'])
    profile['sealed'] = base64.b64decode(profile['sealed'], validate=True)
    return profile


def enroll(host, interface):
    live_interface(interface, host)
    encoded = sys.stdin.buffer.readline(47).rstrip(b'\r\n')
    if len(encoded) != 44:
        raise ValueError('setup expects a 32-byte PSK on private stdin')
    key = bytearray(base64.b64decode(encoded, validate=True))
    del encoded
    try:
        if len(key) != 32:
            raise ValueError('setup expects the exact 32-byte PSK on private stdin')
        private_dir(CONFIG.parent, exact=False)
        CONFIG.mkdir(mode=0o700, exist_ok=True)
        private_dir(CONFIG)
        fd = os.open(CONFIG / '.install-lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        with os.fdopen(fd, 'r+b') as lock:
            lock_info = os.fstat(lock.fileno())
            if not stat.S_ISREG(lock_info.st_mode) or lock_info.st_uid != os.getuid() or stat.S_IMODE(lock_info.st_mode) != 0o600:
                raise ValueError('unsafe Zephyr setup lock')
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if os.path.lexists(PROFILE):
                previous = read_profile()
                if (previous['host'] != host or previous['interface'] != interface
                        or not hmac.compare_digest(key, keytool('open', previous['sealed']))):
                    raise ValueError('refusing to overwrite a different Zephyr profile')
                print('Existing encrypted profile verified')
                return
            sealed = keytool('seal', key)
            if not hmac.compare_digest(key, keytool('open', sealed)):
                raise ValueError('sealed PSK did not decrypt to the supplied key')
            profile = {'version': 1, 'host': str(host), 'interface': interface,
                       'sealed': base64.b64encode(sealed).decode('ascii')}
            with tempfile.TemporaryDirectory(prefix='.enroll-', dir=CONFIG) as stage:
                path = Path(stage) / 'profile.json'
                with path.open('x', encoding='ascii') as stream:
                    os.fchmod(stream.fileno(), 0o600)
                    json.dump(profile, stream, separators=(',', ':'))
                    stream.write('\n')
                    stream.flush()
                    os.fsync(stream.fileno())
                if os.path.lexists(PROFILE):
                    raise ValueError('Zephyr profile appeared concurrently')
                os.replace(path, PROFILE)
            final = read_profile()
            if final['host'] != host or final['interface'] != interface or final['sealed'] != sealed:
                raise ValueError('sealed Zephyr profile readback failed')
            print('Encrypted profile verified')
    finally:
        key[:] = bytes(len(key))


def main():
    os.umask(0o077)
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--host', type=IPv4Address, help='board IPv4 (default: enrolled address)')
    p.add_argument('--port', type=int, default=zephyr_wifi.DEFAULT_PORT)
    p.add_argument('--interface', help='bind to this local interface instead of the enrolled interface')
    p.add_argument('--mode', choices=('zephyr', 'legacy', 'raw'), default='zephyr',
                   help='legacy: line editor; raw: TLS terminal from byte zero without Zephyr negotiation')
    p.add_argument('--psk-file', type=Path, help='explicit encrypted PSK file required for a different endpoint')
    p.add_argument('--psk-identity', type=zephyr_wifi.parse_identity, help='public identity for --psk-file')
    p.add_argument('--command', action='append', help='send one line; repeat for more commands')
    p.add_argument('--enroll', metavar='INTERFACE', help=argparse.SUPPRESS)
    args = p.parse_args()
    if not 1 <= args.port <= 65535:
        p.error('port must be 1-65535')
    if args.psk_identity is not None and args.psk_file is None:
        p.error('--psk-identity requires --psk-file')
    if args.mode == 'raw' and (args.command is not None or not (sys.stdin.isatty() and sys.stdout.isatty())):
        p.error('raw mode requires interactive stdin and stdout; omit --command')
    try:
        if args.enroll is not None:
            if args.host is None or args.command is not None or sys.stdin.isatty():
                p.error('setup requires a board address and private input supplied by the installer')
            if (args.port != zephyr_wifi.DEFAULT_PORT or args.mode != 'zephyr'
                    or args.interface is not None or args.psk_file is not None):
                p.error('setup cannot be combined with endpoint or session overrides')
            enroll(args.host, args.enroll)
        else:
            profile = read_profile()
            host = args.host or profile['host']
            if args.psk_file is None and (host != profile['host'] or args.port != zephyr_wifi.DEFAULT_PORT):
                raise ValueError('The enrolled PSK is restricted to its enrolled IP and TCP port 2323; supply --psk-file for a different endpoint.')
            interface = live_interface(args.interface or profile['interface'], host)
            key = (zephyr_wifi.load_psk(args.psk_file) if args.psk_file is not None
                   else keytool('open', profile['sealed']))
            zephyr_wifi.session(SimpleNamespace(host=str(host), port=args.port, timeout=8,
                                               lan_interface=interface, command=args.command, mode=args.mode,
                                               psk_identity=args.psk_identity or zephyr_wifi.IDENTITY), key)
        return 0
    except (OSError, ValueError, subprocess.TimeoutExpired) as e:
        print(f'zephyr-lan: {e}', file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == '__main__':
    raise SystemExit(main())
