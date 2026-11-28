"""Upgrade the reviewed USB helper and launchers on existing Termux installs."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import shlex
import subprocess

DEVICES = {'phone': ('100.90.66.4:27184', 'B6RC955DKNK7XCMF'),
           'tablet': ('100.90.66.5:27184', '2c692995')}
ROOT = Path(__file__).resolve().parent
PREFIX = '/data/data/com.termux/files/usr'
BRIDGE = '6cec3752b60cb93c51d6d85a04fbe7ae434b311f'
JAR_HASH = 'efa52bb0c070a17bad01dd4569e80ad045ba288428b6b93d91d352038752c774'
PREVIOUS = {
    'usb-serial-binder.jar': 'b882d6b31f675352b8af173a0fafa38bd288dc095efe0ae390a3f93bab769f18',
    'usb-serial': 'a9fdd63085f1b1d574314008db1af11995066a73c135005c2d29dfaa0e2e7505',
    'zephyr-shell': '664f6f261ef67ec9c4eb0d4f40e44fa9c703dab2aac4badaff413b0c15dde061',
}
REMOTE = r'''
import base64, fcntl, hashlib, json, os, stat, subprocess, sys, tempfile
from pathlib import Path

def sha(data):
    return hashlib.sha256(data).hexdigest()

prefix = Path(sys.argv[1]); uid = os.geteuid(); os.umask(0o077)
lib = prefix.parent/'home/.local/lib/usb-serial'
bindir = prefix/'bin'
for path, private in [(lib, True), (bindir, False)]:
    st = path.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != uid or (private and stat.S_IMODE(st.st_mode) != 0o700):
        raise ValueError('Unexpected install directory')
link = bindir/'usb-serial'
if not link.is_symlink() or link.readlink() != lib/'usb-serial':
    raise ValueError('Unexpected usb-serial link')

payload = json.load(sys.stdin)
paths = [(lib/'usb-serial-binder.jar', 0o400), (lib/'usb-serial', 0o700), (bindir/'zephyr-shell', 0o700)]
if set(payload) != {p.name for p, _ in paths}:
    raise ValueError('Unexpected paths in payload')

def read(path, mode):
    with os.fdopen(os.open(path, os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK), 'rb') as f:
        st = os.fstat(f.fileno())
        if (not stat.S_ISREG(st.st_mode) or st.st_uid != uid or
                stat.S_IMODE(st.st_mode) != mode or not 0 < st.st_size <= 100000):
            raise ValueError('Unexpected mode, owner or size: '+path.name)
        return f.read()

def write(path, mode, data):
    with path.open('xb') as f:
        f.write(data); f.flush(); os.fchmod(f.fileno(), mode); os.fsync(f.fileno())

lock = os.open(lib/'.miniterm-upgrade.lock', os.O_CREAT|os.O_NOFOLLOW|os.O_RDWR, 0o600)
with os.fdopen(lock, 'rb') as guard:
    st = os.fstat(guard.fileno())
    if not stat.S_ISREG(st.st_mode) or st.st_uid != uid or stat.S_IMODE(st.st_mode) != 0o600:
        raise ValueError('Unexpected upgrade lock')
    fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
    plan = []
    for path, mode in paths:
        old_hash, new_hash, encoded = payload[path.name]
        new = base64.b64decode(encoded, validate=True)
        before = read(path, mode)
        if sha(new) != new_hash or sha(before) not in (old_hash, new_hash):
            raise ValueError('Unexpected bytes for '+path.name)
        if before != new:
            backup = lib/(path.name+'.before-miniterm-'+old_hash[:12])
            if not os.path.lexists(backup):
                with tempfile.TemporaryDirectory(dir=lib, prefix='.miniterm-backup-') as tmp:
                    source = Path(tmp)/'previous'
                    write(source, mode, before)
                    os.replace(source, backup)
            if read(backup, mode) != before:
                raise ValueError('Backup mismatch: '+path.name)
            plan.append((path, mode, before, new))
    for path, mode, before, new in plan:
        with tempfile.TemporaryDirectory(dir=path.parent, prefix='.miniterm-upgrade-') as tmp:
            staged = Path(tmp)/'new'
            write(staged, mode, new)
            if read(path, mode) != before:
                raise ValueError('Concurrent file change: '+path.name)
            os.replace(staged, path)
            if read(path, mode) != new:
                raise ValueError('Installed readback mismatch: '+path.name)
    for path, mode in paths:
        if sha(read(path, mode)) != payload[path.name][1]:
            raise ValueError('Final readback mismatch: '+path.name)
    help_output = subprocess.check_output([str(bindir/'zephyr-shell'), 'usb', '--help'], timeout=8)
    if b'--miniterm' not in help_output:
        raise ValueError('Active wrapper did not resolve to the new CLI')
    for path, mode in paths:
        print(path.name, sha(read(path, mode)))
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('target', choices=DEVICES)
    parser.add_argument('--bridge', type=Path, default=Path('E:/OpenSource/android-usb-serial-bridge'))
    args = parser.parse_args()
    def sha(data):
        return hashlib.sha256(data).hexdigest()
    jar = (ROOT/'artifacts/usb-serial-binder-miniterm.jar').read_bytes()
    if sha(jar) != JAR_HASH:
        raise SystemExit('Reviewed Binder JAR digest mismatch')
    def source(path):
        return subprocess.check_output(['git','-C',str(args.bridge),'show',BRIDGE+':'+path], timeout=8)
    cli = f'#!{PREFIX}/bin/python3\n'.encode() + source('termux/usb-serial').split(b'\n',1)[1]
    files = {'usb-serial-binder.jar': jar, 'usb-serial': cli,
             'zephyr-shell': source('integrations/zephyr/zephyr-shell')}
    endpoint, serial = DEVICES[args.target]
    adb = ['adb','-s',endpoint,'shell','-T']
    if subprocess.check_output(adb+['getprop ro.serialno; id -u'], timeout=8).decode().splitlines() != [serial,'2000']:
        raise SystemExit('Wrong device or management identity')
    cmd = shlex.join(['env','PATH='+PREFIX+'/bin:/system/bin',PREFIX+'/bin/python3','-B','-c',REMOTE,PREFIX])
    payload = {name: [PREVIOUS[name], sha(data), base64.b64encode(data).decode()] for name,data in files.items()}
    actual = subprocess.check_output(adb+['run-as com.termux '+cmd], input=json.dumps(payload).encode(), timeout=25).decode().splitlines()
    if actual != [name+' '+sha(data) for name,data in files.items()]:
        raise SystemExit('Missing exact installed readback')
    print(args.target, 'USB scripts and Binder JAR verified; no USB opening or approval changes')


if __name__ == '__main__':
    main()
