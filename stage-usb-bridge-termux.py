"""Stage the non-secret USB serial client in an existing Termux profile.

Does not install an APK or write broker UID metadata; those require an exact
installed APK readback. Refuses to replace pre-existing files.
"""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import shlex
import subprocess

REPO = Path('E:/OpenSource/android-usb-serial-bridge')
TARGETS = {'tablet': ('100.90.66.5:27184', '2c692995'),
           'phone': ('100.90.66.4:27184', 'B6RC955DKNK7XCMF')}
PREFIX = '/data/data/com.termux/files/usr'
REMOTE = r'''
import base64, ctypes, hashlib, json, os, stat, sys, tempfile
from pathlib import Path
home = Path('/data/data/com.termux/files/home')
prefix = Path('/data/data/com.termux/files/usr')
lib = home / '.local/lib/usb-serial'
if os.geteuid() % 100000 not in range(10000, 20000):
    raise SystemExit('Expected an Android application UID')
os.umask(0o077)
files = {lib/'usb-serial': 0o700, lib/'usb-serial-binder.jar': 0o400,
         lib/'zephyr-shell': 0o700}
payloads = json.loads(sys.stdin.buffer.read(65536))
if set(payloads) != {p.name for p in files}:
    raise SystemExit('Invalid payload manifest')

def well_owned(info, mode, exact=False):
    return info.st_uid == os.getuid() and (not exact or stat.S_IMODE(info.st_mode) == mode)

def validate_directory(path, create=False):
    if create:
        path.mkdir(mode=0o700, exist_ok=True)
    obj = path.lstat()
    if not stat.S_ISDIR(obj.st_mode) or not well_owned(obj, 0o700, path == lib):
        raise SystemExit(f'Unsafe directory: {path.name}')

validate_directory(home)
validate_directory(prefix/'bin')
for path in (home/'.local', home/'.local/lib', lib):
    validate_directory(path, create=True)
link = prefix/'bin/usb-serial'
if os.path.lexists(link) and (not link.is_symlink() or link.readlink() != lib/'usb-serial'):
    raise SystemExit('Existing usb-serial launcher differs; no replacement.')

def verify(path, mode, digest):
    existing = path.lstat()
    if (not stat.S_ISREG(existing.st_mode) or not well_owned(existing, mode, True)
            or hashlib.sha256(path.read_bytes()).hexdigest() != digest):
        raise SystemExit(f'Existing file differs: {path.name}; no replacement.')

def publish(tmp, path):
    # Both paths are in the private Termux filesystem. Fail closed on a
    # concurrent install; hard links are not permitted under run-as here.
    rename = ctypes.CDLL('libc.so', use_errno=True).renameat2
    rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int,
                       ctypes.c_char_p, ctypes.c_uint)
    rename.restype = ctypes.c_int
    at_fdcwd, rename_noreplace = -100, 1
    if rename(at_fdcwd, os.fsencode(tmp), at_fdcwd, os.fsencode(path), rename_noreplace):
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err), str(path))

planned = []
for path, mode in files.items():
    encoded, expected = payloads[path.name]
    data = base64.b64decode(encoded, validate=True)
    if hashlib.sha256(data).hexdigest() != expected:
        raise SystemExit('Ingress integrity check failed')
    if os.path.lexists(path):
        verify(path, mode, expected)
    else:
        planned.append((path, mode, data))
for path, mode, data in planned:
    with tempfile.TemporaryDirectory(prefix='.usb-stage-', dir=path.parent) as work:
        tmp = Path(work)/'payload'
        with tmp.open('xb') as handle:
            handle.write(data)
            handle.flush()
            os.fchmod(handle.fileno(), mode)
            os.fsync(handle.fileno())
        publish(tmp, path)
if not os.path.lexists(link):
    link.symlink_to(lib/'usb-serial')
for path, mode in files.items():
    verify(path, mode, payloads[path.name][1])
if not link.is_symlink() or link.readlink() != lib/'usb-serial':
    raise SystemExit('Wrong final launcher target')
print('FILES_VERIFIED')
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('target', choices=TARGETS)
    target = parser.parse_args().target
    transport, hardware = TARGETS[target]
    adb = ['adb', '-s', transport, 'shell', '-T']
    def shell(command, data=None):
        result = subprocess.run(adb + [command], input=data, timeout=18, stdout=subprocess.PIPE)
        if result.returncode:
            raise SystemExit(f'Authenticated Android operation failed (exit {result.returncode}).')
        return result.stdout.decode('utf-8').splitlines()
    if shell('getprop ro.serialno') != [hardware]:
        raise SystemExit('Unexpected hardware identity')
    def app(command, data=None):
        return shell('run-as com.termux /system/bin/sh -c ' + shlex.quote(command), data)
    jar = REPO / 'build/dist/usb-serial-binder.jar'
    jar_bytes = jar.read_bytes()
    manifest = json.loads(jar.with_name('SHA256.json').read_text(encoding='utf-8'))
    if manifest.get(jar.name) != hashlib.sha256(jar_bytes).hexdigest():
        raise SystemExit('Jar does not match the build receipt')
    tool = (REPO/'termux/usb-serial').read_bytes().split(b'\n', 1)[1]
    artifacts = {'usb-serial': f'#!{PREFIX}/bin/python3\n'.encode() + tool,
                 'usb-serial-binder.jar': jar_bytes,
                 'zephyr-shell': (REPO/'integrations/zephyr/zephyr-shell').read_bytes()}
    wire = {name: [base64.b64encode(data).decode(), hashlib.sha256(data).hexdigest()]
            for name, data in artifacts.items()}
    if app(f'{PREFIX}/bin/python3 -B -c ' + shlex.quote(REMOTE), json.dumps(wire).encode()) != ['FILES_VERIFIED']:
        raise SystemExit('Missing final file verification marker')
    help_output = app(f'PATH={PREFIX}/bin:/system/bin /data/data/com.termux/files/home/.local/lib/usb-serial/zephyr-shell usb --help')
    if not help_output or not help_output[0].startswith('usage: usb-serial open '):
        raise SystemExit('The exact Zephyr launcher did not reach its serial client')
    print(f'{target}: private Termux files read back; staged zephyr-shell usb --help works. No active Zephyr shortcut or broker UID changes.')


if __name__ == '__main__':
    main()
