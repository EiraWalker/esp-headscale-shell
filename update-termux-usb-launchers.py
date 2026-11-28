"""Update only the two USB launchers on identity-verified, preconfigured devices."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import shlex
import subprocess

REPO = Path('E:/OpenSource/android-usb-serial-bridge')
BASE = 'a18af6fb7da0a351d9b39db6ab462a98cb69a850'
FILES = '/data/data/com.termux/files'
PREFIX = FILES + '/usr'
LIB = FILES + '/home/.local/lib/usb-serial'
TARGETS = {'phone': ('100.90.66.4:27184', 'B6RC955DKNK7XCMF'),
           'tablet': ('100.90.66.5:27184', '2c692995')}

REMOTE = r'''
import base64, hashlib, json, os, stat, sys, tempfile
from pathlib import Path

prefix, lib = map(Path, sys.argv[1:3])
request = json.load(sys.stdin)
uid = os.geteuid()
os.umask(0o077)

def checked(path, mode, directory=False):
    st = path.lstat()
    if st.st_uid != uid or stat.S_IMODE(st.st_mode) != mode or not (
            stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode)):
        raise RuntimeError(f'Unexpected type, owner or mode: {path.name}')
    return None if directory else path.read_bytes()

def sha(data):
    return hashlib.sha256(data).hexdigest()

def write_new(path, data):
    with path.open('xb') as f:
        f.write(data)
        os.fchmod(f.fileno(), 0o700)
        f.flush()
        os.fsync(f.fileno())

checked(lib, 0o700, True)
link, cli = prefix/'bin/usb-serial', lib/'usb-serial'
if not link.is_symlink() or link.readlink() != cli:
    raise RuntimeError('Unexpected USB CLI link')
if sha(checked(lib/'usb-serial-binder.jar', 0o400)) != request['jar']:
    raise RuntimeError('Unexpected USB Binder helper; no files changed')
if checked(lib/'usb-serial.uid', 0o600) != (str(request['uid'])+'\n').encode():
    raise RuntimeError('Unexpected broker identity; no files changed')

changes = []
for target, previous, candidate in (
        (cli, *request['cli']),
        (prefix/'bin/zephyr-shell', *request['wrapper'])):
    before = checked(target, 0o700)
    after = base64.b64decode(candidate, validate=True)
    if before == after:
        continue
    if sha(before) != previous:
        raise RuntimeError(f'Refusing to replace a modified {target.name}')
    backup = lib/(target.name + '.before-doctor-' + previous[:12])
    if os.path.lexists(backup) and checked(backup, 0o700) != before:
        raise RuntimeError(f'Unexpected backup: {backup.name}')
    changes.append((target, before, after, backup))

for target, before, after, backup in changes:
    if not os.path.lexists(backup):
        write_new(backup, before)
    if checked(backup, 0o700) != before:
        raise RuntimeError(f'Backup readback failed: {backup.name}')
    with tempfile.TemporaryDirectory(dir=target.parent, prefix='.zephyr-next-') as scratch:
        staged = Path(scratch)/target.name
        write_new(staged, after)
        if checked(target, 0o700) != before:
            raise RuntimeError(f'Concurrent change detected: {target.name}')
        os.replace(staged, target)

for target, attr in ((cli, 'cli'), (prefix/'bin/zephyr-shell', 'wrapper')):
    val = checked(target, 0o700)
    if val != base64.b64decode(request[attr][1], validate=True):
        raise RuntimeError(f'Installed launcher readback failed: {target.name}')
    print(f'{target.name} SHA256={sha(val)}')
'''


def run(target):
    address, serial = TARGETS[target]
    adb = ['adb', '-s', address, 'shell', '-T']

    def remote(command, data=None, check=True):
        return subprocess.run([*adb, command], input=data, capture_output=True, timeout=18, check=check)

    if remote('getprop ro.serialno; id -u').stdout.decode().splitlines() != [serial, '2000']:
        raise RuntimeError(f'{target}: private-adbd identity mismatch')
    name = 'io.github.eirawalker.usbserialbridge'
    rows = remote(f'cmd package list packages -U --user 0 {name}').stdout.decode().splitlines()
    ids = [line[len(f'package:{name} uid:'):] for line in rows if line.startswith(f'package:{name} uid:')]
    if len(ids) != 1 or not ids[0].isascii() or not ids[0].isdecimal():
        raise RuntimeError('Cannot identify the exact broker UID')
    request = {'uid': int(ids[0]), 'jar': 'b882d6b31f675352b8af173a0fafa38bd288dc095efe0ae390a3f93bab769f18'}
    for key, path in [('cli', 'termux/usb-serial'), ('wrapper', 'integrations/zephyr/zephyr-shell')]:
        old = subprocess.check_output(['git', 'show', f'{BASE}:{path}'], cwd=REPO)
        new = (REPO/path).read_bytes()
        if key == 'cli':
            shebang = f'#!{PREFIX}/bin/python3\n'.encode()
            old, new = [shebang + data.split(b'\n', 1)[1] for data in (old, new)]
        request[key] = [hashlib.sha256(old).hexdigest(), base64.b64encode(new).decode()]
    def termux(*args, data=None, check=True):
        command = f'PATH={PREFIX}/bin:/system/bin ' + shlex.join(args)
        return remote('run-as com.termux /system/bin/sh -c ' + shlex.quote(command), data, check)

    print(f'{target} over private-adbd:')
    updated = termux(f'{PREFIX}/bin/python3', '-B', '-c', REMOTE, PREFIX, LIB,
                     data=json.dumps(request).encode(), check=False)
    print(updated.stdout.decode().rstrip())
    if updated.returncode:
        raise RuntimeError(updated.stderr.decode(errors='replace').strip())
    for launch in [('zephyr-shell', '--help'), ('zephyr-shell', 'doctor')]:
        result = termux(*launch, check=False)
        out, err = result.stdout.decode(), result.stderr.decode(errors='replace')
        if launch[-1] == '--help' and (result.returncode or 'zephyr-shell doctor' not in out):
            raise RuntimeError(f'Unexpected installed help: {result.returncode}')
        print(f'{shlex.join(launch)} (exit {result.returncode}):\n{out.rstrip()}')
        if err:
            print(err.rstrip())
        if launch[-1] == 'doctor' and not any(msg in out + err for msg in (
                'Broker reachable:', 'Approve Termux in USB Serial Bridge')):
            raise RuntimeError('Installed diagnostic did not reach the broker')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('target', choices=TARGETS)
    run(parser.parse_args().target)
