"""Activate the staged USB client only after verifying the installed broker APK."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shlex
import subprocess

TARGETS = {'phone': ('100.90.66.4:27184', 'B6RC955DKNK7XCMF'),
           'tablet': ('100.90.66.5:27184', '2c692995')}
PACKAGE = 'io.github.eirawalker.usbserialbridge'
CLIENT = Path('E:/OpenSource/android-usb-serial-bridge')
PFX = '/data/data/com.termux/files/usr'
ROOT = '/data/data/com.termux/files/home/.local/lib/usb-serial'
LEGACY = {
    'phone': '78273620544d653f34e367673c943233d4e1b4b516875e8a3a978aacb929a044',
    'tablet': '6b84cf626faa8f5ccc8f2c995699da810329619565c4e7411f0cd0c26b7df8bd',
}
REMOTE = r'''
import hashlib, json, os, stat, sys, tempfile, zipfile
from pathlib import Path

lib, prefix = map(Path, sys.argv[1:3])
request = json.load(sys.stdin)
uid = request['uid']
me = os.geteuid()
if uid == me or uid // 100000 != me // 100000 or not 10000 <= uid % 100000 <= 19999:
    raise SystemExit('Broker must have a distinct application UID in this profile')
os.umask(0o077)

def checked(path, mode, directory=False):
    s = path.lstat()
    if (s.st_uid != me or stat.S_IMODE(s.st_mode) != mode
            or not (stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode))):
        raise SystemExit(f'Unexpected owner or permissions: {path.name}')
    return path if directory else path.read_bytes()

def sha(data):
    return hashlib.sha256(data).hexdigest()

def write_new(path, data, mode):
    with path.open('xb') as f:
        f.write(data)
        f.flush()
        os.fchmod(f.fileno(), mode)
        os.fsync(f.fileno())

def exists(path):
    return os.path.lexists(path)

checked(lib, 0o700, True)
jar = lib / 'usb-serial-binder.jar'
checked(jar, 0o400)
with zipfile.ZipFile(jar) as z:
    if sha(z.read('classes.dex')) != request['dex']:
        raise SystemExit('Staged Termux DEX differs from the verified candidate')
cli = lib / 'usb-serial'
if sha(checked(cli, 0o700)) != request['cli']:
    raise SystemExit('Unexpected USB CLI candidate')
link = prefix / 'bin/usb-serial'
if not link.is_symlink() or link.readlink() != cli:
    raise SystemExit('Unexpected USB CLI link')
wrapper = checked(lib / 'zephyr-shell', 0o700)
if sha(wrapper) != request['wrapper']:
    raise SystemExit('Unexpected Zephyr shortcut candidate')
active = prefix / 'bin/zephyr-shell'
old = checked(active, 0o700) if exists(active) else None
replace = old is not None and old != wrapper
if replace and sha(old) != request['legacy']:
    raise SystemExit('Refusing to replace an unrelated Zephyr shortcut')
metadata = lib / 'usb-serial.uid'
meta = f'{uid}\n'.encode('ascii')
if exists(metadata) and checked(metadata, 0o600) != meta:
    raise SystemExit('Refusing to replace existing broker identity')
if replace:
    backup = lib / 'zephyr-shell.previous'
    if not exists(backup):
        write_new(backup, old, 0o700)
    if checked(backup, 0o700) != old:
        raise SystemExit('Invalid legacy shortcut backup')
if not exists(metadata):
    write_new(metadata, meta, 0o600)
if old is None:
    write_new(active, wrapper, 0o700)
elif replace:
    with tempfile.TemporaryDirectory(prefix='.zephyr-activate-', dir=active.parent) as scratch:
        staged = Path(scratch) / 'shortcut'
        write_new(staged, wrapper, 0o700)
        if checked(active, 0o700) != old:
            raise SystemExit('Active shortcut changed during activation')
        os.replace(staged, active)
if checked(active, 0o700) != wrapper or checked(metadata, 0o600) != meta:
    raise SystemExit('Final readback does not match')
print('USB_CLIENT_ACTIVATED')
'''


def sha(data):
    return hashlib.sha256(data).hexdigest()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('target', choices=TARGETS)
    p.add_argument('candidate_dir', type=Path)
    args = p.parse_args()
    address, serial = TARGETS[args.target]
    adb = ['adb', '-s', address, 'shell', '-T']

    def run(cmd, stdin=None):
        return subprocess.run(adb + [cmd], input=stdin, capture_output=True, timeout=20)

    def check(cmd):
        result = run(cmd)
        if result.returncode:
            raise SystemExit('Authenticated remote inspection failed')
        return result.stdout.decode('utf-8').splitlines()

    if check('getprop ro.serialno') != [serial]:
        raise SystemExit('Wrong Android device')
    receipt = json.loads((args.candidate_dir / 'evidence.json').read_text(encoding='utf-8'))
    package = check('pm path ' + PACKAGE)
    if len(package) != 1 or not re.fullmatch(r'package:/data/app/[^\s]+/base\.apk', package[0]):
        raise SystemExit('Install the exact signed broker first')
    actual = check('sha256sum ' + shlex.quote(package[0][8:]))
    if len(actual) != 1 or actual[0].split()[0] != receipt['candidates']['broker']['signed_sha256']:
        raise SystemExit('Installed APK does not match the verified candidate')
    results = check(f'cmd package list packages -U --user 0 {PACKAGE}')
    uid_lines = [m[1] for line in results if (m := re.fullmatch('package:' + re.escape(PACKAGE) + r' uid:([0-9]+)', line))]
    if len(uid_lines) != 1:
        raise SystemExit('Cannot uniquely identify the installed broker UID')
    from zipfile import ZipFile
    jar = args.candidate_dir / 'usb-serial-binder.jar'
    if sha(jar.read_bytes()) != receipt['termux']['sha256']:
        raise SystemExit('Wrong reference JAR')
    with ZipFile(jar) as reference:
        dex_hash = sha(reference.read('classes.dex'))
    cli = (CLIENT / 'termux/usb-serial').read_bytes().split(b'\n', 1)[1]
    wrapper = (CLIENT / 'integrations/zephyr/zephyr-shell').read_bytes()
    payload = {'uid': int(uid_lines[0]), 'dex': dex_hash, 'cli': sha(f'#!{PFX}/bin/python3\n'.encode() + cli),
               'wrapper': sha(wrapper), 'legacy': LEGACY[args.target]}
    result = run('run-as com.termux ' + shlex.join([PFX+'/bin/python3', '-B', '-c', REMOTE, ROOT, PFX]),
                 json.dumps(payload).encode())
    if result.returncode != 0 or result.stdout.decode().splitlines() != ['USB_CLIENT_ACTIVATED']:
        raise SystemExit('Activation failed: ' + result.stderr.decode('utf-8', errors='replace').strip())
    env = f'PATH={PFX}/bin:/system/bin {PFX}/bin/zephyr-shell usb --help'
    output = check('run-as com.termux /system/bin/sh -c ' + shlex.quote(env))
    if not output or not output[0].startswith('usage: usb-serial open '):
        raise SystemExit('Activated shortcut did not reach the USB CLI')
    print(f'{args.target}: installed broker identity and active Zephyr USB shortcut verified')


if __name__ == '__main__':
    main()
