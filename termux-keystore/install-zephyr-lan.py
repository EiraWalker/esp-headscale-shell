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


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('target', choices=DEVICES)
    p.add_argument('--host', type=IPv4Address)
    p.add_argument('--stage-only', action='store_true')
    args = p.parse_args()
    ip = args.host or IPv4Address((ROOT/'shell-private/last-ip.txt').read_text(encoding='ascii').strip())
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
    installed = app(['sha256sum', PREFIX+'/share/zephyr-termux/zephyr_wifi.py'])
    if len(installed) != 1 or installed[0].split()[0] != hashlib.sha256((ROOT/'termux-client/zephyr_wifi.py').read_bytes()).hexdigest():
        raise SystemExit('The installed TLS client is not the verified version')
    with TemporaryDirectory(dir=SCRATCH,prefix='zephyr-lan-release-') as tmp:
        files = {'zephyr-lan-key.jar':build(Path(tmp)), 'zephyr-lan':(HERE/'zephyr-lan.py').read_bytes()}
    data = {n:[base64.b64encode(b).decode('ascii'),hashlib.sha256(b).hexdigest()] for n,b in files.items()}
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
