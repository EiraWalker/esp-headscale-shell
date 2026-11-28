"""Probe TLS from the verified Termux UID; transfer the key over ADB stdin only."""
import argparse
import importlib
import re
import secrets
import subprocess

p = argparse.ArgumentParser()
p.add_argument('transport')
p.add_argument('hardware_serial')
p.add_argument('host')
p.add_argument('--lan-interface', nargs=2)
a = p.parse_args()
adb = ['adb', '-s', a.transport]
serial = subprocess.check_output(adb + ['shell', '-T', 'getprop ro.serialno'], timeout=8).decode().strip()
if serial != a.hardware_serial:
    raise SystemExit('Android identity does not match the intended device.')
if not re.fullmatch(r'192\.168\.5\.[0-9]{1,3}', a.host):
    raise SystemExit('LAN host is outside the observed trusted local subnet.')
code = '''import socket,ssl,sys
key = sys.stdin.buffer.read(32)
if len(key) != 32:
    raise SystemExit("Short credential input")
from types import SimpleNamespace
sys.path.insert(0, "/data/data/com.termux/files/usr/share/zephyr-termux")
import zephyr_wifi as client
client.session(SimpleNamespace(host=sys.argv[1], port=2323, timeout=6,
    lan_interface=sys.argv[3:] or None,
    command=["board ping " + sys.argv[2], "board status"]), key)
'''
import shlex
cmd = 'run-as com.termux /data/data/com.termux/files/usr/bin/python -c ' + shlex.quote(code)
token = 'android-' + secrets.token_hex(5)
cmd += ' ' + shlex.quote(a.host) + ' ' + shlex.quote(token)
if a.lan_interface:
    cmd += ' ' + ' '.join(shlex.quote(value) for value in a.lan_interface)
key = bytes.fromhex(importlib.import_module('zephyr-board').read_credentials()['psk'])
result = subprocess.run(adb + ['shell', '-T', cmd], input=key, stdout=subprocess.PIPE, timeout=18, check=True)
text = result.stdout.decode('ascii')
assert 'PONG ' + token in text and 'ip=' + a.host in text, 'Missing authenticated Zephyr replies'
print(text.strip())
