"""Install and verify the private, Keystore-backed Zephyr LAN command on an approved device."""
import argparse
import base64
import hashlib
import importlib
from ipaddress import IPv4Address
import json
from pathlib import Path
import re
import secrets
import shlex
import subprocess
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
SDK = Path('E:/AI-Agent/Hermes/ops/termux-k390/toolchain/android-sdk')
SCRATCH = Path('E:/AI-Agent/Hermes/cache/scratch')
HOME = '/data/data/com.termux/files/home'
PREFIX = '/data/data/com.termux/files/usr'
DEVICES = {'phone': ('100.90.66.4:27184', 'B6RC955DKNK7XCMF'),
           'tablet': ('100.90.66.5:27184', '2c692995')}

WIFI_SOURCE = ROOT/'termux-client/zephyr_wifi.py'
LAUNCHER_SOURCE = HERE/'zephyr-lan.py'

STAGE = r'''
import base64, ctypes, hashlib, json, os, stat, sys, tempfile
from pathlib import Path
home, prefix = map(Path, sys.argv[1:3])
os.umask(0o077)
root = home/'.local/lib/zephyr-lan'
me = os.getuid()
def directory(path, exact=False):
    st = path.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != me or (exact and stat.S_IMODE(st.st_mode) != 0o700):
        raise SystemExit('Unexpected directory: '+path.name)
for p in (home, prefix/'bin'):
    directory(p)
for sub in ('.local', '.local/lib', '.local/lib/zephyr-lan', '.config'):
    p = home/sub
    p.mkdir(mode=0o700, exist_ok=True)
    directory(p, p == root)
def verify(path, mode, digest):
    st = path.lstat()
    if (not stat.S_ISREG(st.st_mode) or st.st_uid != me or stat.S_IMODE(st.st_mode) != mode
            or hashlib.sha256(path.read_bytes()).hexdigest() != digest):
        raise SystemExit('Refusing to replace file: '+path.name)
paths = {root/'zephyr-lan-key.jar':0o400, prefix/'bin/zephyr-lan':0o700}
payload = json.load(sys.stdin)
if set(payload) != {p.name for p in paths}:
    raise SystemExit('Unexpected payload names')
rename = ctypes.CDLL('libc.so', use_errno=True).renameat2
rename.argtypes = (ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint)
rename.restype = ctypes.c_int
missing = []
for path, mode in paths.items():
    raw, expected = payload[path.name]
    content = base64.b64decode(raw, validate=True)
    if hashlib.sha256(content).hexdigest() != expected:
        raise SystemExit('Payload digest mismatch')
    if os.path.lexists(path):
        verify(path, mode, expected)
    else:
        missing.append((path,mode,content))
for path,mode,content in missing:
    with tempfile.TemporaryDirectory(dir=path.parent,prefix='.install-zephyr-lan-') as scratch:
        src = Path(scratch)/'payload'
        with src.open('xb') as f:
            f.write(content); f.flush(); os.fchmod(f.fileno(),mode); os.fsync(f.fileno())
        if rename(-100,os.fsencode(src),-100,os.fsencode(path),1):
            code = ctypes.get_errno()
            raise OSError(code,os.strerror(code))
for path,mode in paths.items():
    verify(path,mode,payload[path.name][1])
print('Zephyr LAN helper hashes and permissions verified')
'''

UPGRADE = r'''
import base64, fcntl, hashlib, json, os, stat, sys, tempfile
from contextlib import contextmanager
from pathlib import Path

# Exact installed bytes from e445af2a85ece21c7f5d9312af325082951c30fa.
# Do not reorder: the old launcher can use the new module, not the reverse.
OLD = {
    'zephyr_wifi.py': '3f030df7ca5ff7efffd9ee9f6b0a73299902efb57b014d4bf74efd99498afeda',
    'zephyr-lan': '30c1556232ada66886e6c919a5c27b9479d691db2460372389ae5370daa60d1b',
}
home, prefix = map(Path, sys.argv[1:3])
private = home/'.local/lib/zephyr-lan'
backup = private/'wifi-upgrade-e445af2.json'
targets = {
    'zephyr_wifi.py': (prefix/'share/zephyr-termux/zephyr_wifi.py', 0o600),
    'zephyr-lan': (prefix/'bin/zephyr-lan', 0o700),
}
MAX_FILE_BYTES = 1024 * 1024
me = os.getuid()
os.umask(0o077)


def digest(content):
    return hashlib.sha256(content).hexdigest()


@contextmanager
def directory(path, mode=None):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if info.st_uid != me or (mode is not None and stat.S_IMODE(info.st_mode) != mode):
            raise ValueError('Unexpected directory owner or mode: '+str(path))
        yield fd
    finally:
        os.close(fd)


def read_file(path, mode):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != me
                or stat.S_IMODE(info.st_mode) != mode or not 0 < info.st_size <= MAX_FILE_BYTES):
            raise ValueError('Unexpected file type, owner, mode or size: '+str(path))
        return stream.read(MAX_FILE_BYTES + 1)


def replace_file(path, mode, content):
    # Stage on the destination filesystem. Never remove the live name.
    fd, temporary = tempfile.mkstemp(prefix='.zephyr-wifi-upgrade-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(content)
            stream.flush()
            os.fchmod(stream.fileno(), mode)
            os.fsync(stream.fileno())
        if read_file(temporary, mode) != content:
            raise ValueError('Wi-Fi upgrade staging readback failed: '+str(path))
        os.replace(temporary, path)
    finally:
        if os.path.lexists(temporary):
            os.unlink(temporary)


def decode_payload(payload):
    if not isinstance(payload, dict) or set(payload) != set(targets):
        raise ValueError('Unexpected upgrade payload names')
    files = {}
    hashes = {}
    for name, item in payload.items():
        if (not isinstance(item, list) or len(item) != 2
                or not all(isinstance(field, str) for field in item)):
            raise ValueError('Unexpected upgrade payload fields: '+name)
        encoded, expected = item
        files[name] = base64.b64decode(encoded, validate=True)
        if not 0 < len(files[name]) <= MAX_FILE_BYTES:
            raise ValueError('Unexpected candidate size: '+name)
        hashes[name] = digest(files[name])
        if hashes[name] != expected or hashes[name] == OLD[name]:
            raise ValueError('Unexpected candidate digest: '+name)
        if b'\r' in files[name]:
            raise ValueError('Candidate must use LF line endings: '+name)
        compile(files[name], name, 'exec')
    if not files['zephyr-lan'].startswith(b'#!/data/data/com.termux/files/usr/bin/python3\n'):
        raise ValueError('Candidate launcher must use the installed Termux Python shebang')
    return files, hashes


def verify_backup(candidate):
    record = json.loads(read_file(backup, 0o600))
    if (not isinstance(record, dict) or set(record) != {'previous', 'candidate'}
            or not isinstance(record['previous'], dict) or set(record['previous']) != set(OLD)
            or any(not isinstance(encoded, str)
                   or digest(base64.b64decode(encoded, validate=True)) != OLD[name]
                   for name, encoded in record['previous'].items())):
        raise ValueError('Invalid Wi-Fi upgrade backup: '+str(backup))
    if record['candidate'] != candidate:
        raise ValueError('Wi-Fi upgrade backup records another candidate; rerun with the original release bytes')


def upgrade(files, candidate, lock):
    previous = {name: read_file(*target) for name, target in targets.items()}
    installed = {name: digest(content) for name, content in previous.items()}
    for name, actual in installed.items():
        if actual not in (OLD[name], candidate[name]):
            raise ValueError(f'Unrecognized installed bytes for {name} (sha256 {actual}); no files replaced')

    has_backup = os.path.lexists(backup)
    if has_backup:
        verify_backup(candidate)
    if installed != candidate:
        if installed == OLD and not has_backup:
            record = {'previous': {name: base64.b64encode(content).decode('ascii')
                                   for name, content in previous.items()}, 'candidate': candidate}
            replace_file(backup, 0o600, json.dumps(record, sort_keys=True).encode('ascii')+b'\n')
            verify_backup(candidate)
            has_backup = True
        elif not has_backup or installed['zephyr-lan'] != OLD['zephyr-lan']:
            raise ValueError('Unsafe mixed Wi-Fi versions; refusing to replace either live file')

    # Sync in publication order even when resuming after a rename but before its fsync.
    if has_backup:
        os.fsync(lock)
    for name, (path, mode) in targets.items():
        if read_file(path, mode) != previous[name]:
            raise ValueError('Installed file changed during Wi-Fi upgrade: '+str(path))
        if installed[name] != candidate[name]:
            replace_file(path, mode, files[name])
        if read_file(path, mode) != files[name]:
            raise ValueError('Wi-Fi upgrade readback failed: '+str(path))
        if has_backup:
            with directory(path.parent) as parent:
                os.fsync(parent)

    verified = {name: digest(read_file(*target)) for name, target in targets.items()}
    if verified != candidate:
        raise ValueError('Wi-Fi upgrade final installed hashes changed')
    for name, actual in verified.items():
        print(f'{name} {actual}')


try:
    files, candidate = decode_payload(json.load(sys.stdin))
    for path in (home, home/'.local', home/'.local/lib', prefix,
                 prefix/'bin', prefix/'share', prefix/'share/zephyr-termux'):
        with directory(path):
            pass
    # Lock the existing private directory, not the live launcher or an expendable lock file.
    with directory(private, 0o700) as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError('Another Wi-Fi upgrade is running') from None
        upgrade(files, candidate, lock)
except (OSError, ValueError, SyntaxError) as error:
    raise SystemExit('Wi-Fi upgrade refused or interrupted: '+str(error)) from None
'''

NEGATIVE = '''
import runpy,sys
ns=runpy.run_path(sys.argv[1]); p=ns['read_profile'](); tampered=bytearray(p['sealed']); tampered[-1]^=1
try:
 ns['keytool']('open',tampered)
except ValueError:
 print('Encrypted profile tamper rejection verified')
else:
 raise SystemExit('Modified profile was accepted')
'''


def build(root):
    api = SDK / 'platforms/android-36/android.jar'
    d8 = SDK / 'build-tools/36.0.0/lib/d8.jar'
    subprocess.run(['javac', '--release', '8', '-Xlint:-options', '-cp', str(api), '-d', str(root),
                    str(HERE/'ZephyrLanKey.java')], check=True, timeout=20)
    jar = root/'zephyr-lan-key.jar'
    subprocess.run(['java', '-cp', str(d8), 'com.android.tools.r8.D8', '--release', '--min-api', '35',
                    '--lib', str(api), '--output', str(jar), str(root/'ZephyrLanKey.class')], check=True, timeout=20)
    return jar.read_bytes()


def encode_files(files):
    return {name: [base64.b64encode(content).decode('ascii'), hashlib.sha256(content).hexdigest()]
            for name, content in files.items()}


def upgrade_wifi(app):
    payload = encode_files({'zephyr_wifi.py': WIFI_SOURCE.read_bytes(), 'zephyr-lan': LAUNCHER_SOURCE.read_bytes()})
    try:
        readback = app([PREFIX+'/bin/python3', '-B', '-c', UPGRADE, HOME, PREFIX], json.dumps(payload).encode('ascii'), 23)
    except subprocess.TimeoutExpired:
        raise SystemExit('Wi-Fi upgrade readback timed out; rerun with the same release bytes') from None
    if sorted(readback) != sorted(f'{name} {fields[1]}' for name, fields in payload.items()):
        raise SystemExit('Missing verified Wi-Fi upgrade readback; rerun with the same release bytes')
    return readback


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('target', choices=DEVICES)
    p.add_argument('--host', type=IPv4Address, help='board IPv4 for enrollment (not used with --upgrade)')
    group = p.add_mutually_exclusive_group()
    group.add_argument('--stage-only', action='store_true', help='install the helper and launcher without enrollment')
    group.add_argument('--upgrade', action='store_true',
                       help='upgrade the known e445af2 Wi-Fi launcher and transport without enrollment; '
                            'rerun with the same release bytes after interruption')
    args = p.parse_args()
    if args.upgrade and args.host is not None:
        p.error('--upgrade cannot be combined with --host')
    address, serial = DEVICES[args.target]
    adb = ['adb', '-s', address, 'shell', '-T']

    def call(command, data=None, timeout=13):
        result = subprocess.run(adb+[command], input=data, capture_output=True, timeout=timeout)
        if result.returncode:
            detail = result.stderr.decode('utf-8', errors='replace').strip().splitlines()
            raise SystemExit('Authenticated operation failed: '+(detail[-1] if detail else f'exit {result.returncode}'))
        return result.stdout.decode('utf-8').splitlines()

    def app(argv, data=None, timeout=13):
        cmd = shlex.join(['env', 'HOME='+HOME, 'PREFIX='+PREFIX, 'PATH='+PREFIX+'/bin:/system/bin', *argv])
        return call('run-as com.termux '+cmd, data, timeout)

    if call('getprop ro.serialno') != [serial] or call('getprop ro.build.version.sdk') != ['35']:
        raise SystemExit('Expected verified Android 15 target')
    if args.upgrade:
        for verified in upgrade_wifi(app):
            print(f'{args.target}: verified installed {verified}', flush=True)
        return

    ip = args.host or IPv4Address((ROOT/'shell-private/last-ip.txt').read_text(encoding='ascii').strip())
    installed = app(['sha256sum', PREFIX+'/share/zephyr-termux/zephyr_wifi.py'])
    if len(installed) != 1 or installed[0].split()[0] != hashlib.sha256(WIFI_SOURCE.read_bytes()).hexdigest():
        raise SystemExit('The installed TLS client is not the verified version')
    with TemporaryDirectory(dir=SCRATCH,prefix='zephyr-lan-release-') as tmp:
        files = {'zephyr-lan-key.jar':build(Path(tmp)), 'zephyr-lan':LAUNCHER_SOURCE.read_bytes()}
    data = encode_files(files)
    python, launch = PREFIX+'/bin/python3', PREFIX+'/bin/zephyr-lan'
    if app([python,'-B','-c',STAGE,HOME,PREFIX],json.dumps(data).encode(),23) != ['Zephyr LAN helper hashes and permissions verified']:
        raise SystemExit('Missing install readback')
    print(f'{args.target}: verified command and AndroidKeyStore helper installed',flush=True)
    if args.stage_only:
        return
    if call('dumpsys trust | grep -m 1 -o deviceLocked=.') != ['deviceLocked=0']:
        raise SystemExit(f'Unlock the {args.target} normally to finalize the encrypted profile')
    sys.path.insert(0, str(ROOT))
    key = bytearray.fromhex(importlib.import_module('zephyr-board').read_credentials()['psk'])
    try:
        status = app([launch,'--host',str(ip),'--enroll','wlan0'],base64.b64encode(key)+b'\n',27)
    finally:
        key[:] = bytes(len(key))
    if status not in (['Encrypted profile verified'], ['Existing encrypted profile verified']):
        raise SystemExit('Missing encrypted profile readback')
    print(f'{args.target}: {status[0]}',flush=True)
    if app([python,'-B','-c',NEGATIVE,launch],timeout=19) != ['Encrypted profile tamper rejection verified']:
        raise SystemExit('Ciphertext tampering test failed')
    token = 'sealed-'+secrets.token_hex(6)
    response = app([launch,'--command','board ping '+token,'--command','board status'], timeout=24)
    if not any(s.strip() == 'PONG '+token for s in response) or not any(re.fullmatch(
            r'BOARD Zephyr [0-9.]+ uptime_ms=[0-9]+ ip='+re.escape(str(ip))+r' net_error=0', s.strip()) for s in response):
        raise SystemExit('No expected authenticated reply using the saved key without stdin')
    print(f'{args.target}: saved-key Wi-Fi PONG and board status passed without key input',flush=True)


if __name__ == '__main__':
    main()
