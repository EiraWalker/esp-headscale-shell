import argparse
import re
import secrets
import socket
import time

import serial

p = argparse.ArgumentParser()
p.add_argument('transport', choices=['usb'])
p.add_argument('--port', default='COM3')
a = p.parse_args()
io = serial.Serial(port=None, baudrate=115200, timeout=.25, write_timeout=3)
io.dtr = io.rts = False
io.port = a.port
io.open()
send, read = io.write, lambda: io.read(256)

def request(cmd, required):
    send(cmd.encode('ascii') + b'\r')
    end = time.monotonic() + 4
    out = b''
    while time.monotonic() < end:
        try:
            out += read()
        except TimeoutError:
            continue
        if re.search(required, out):
            print(re.search(required, out)[0].decode('ascii'))
            return
    raise SystemExit(f'{a.transport}: no expected response for {cmd!r}; received {out[-420:]!r}')

with io:
    token = secrets.token_hex(5)
    request('board ping ' + token, rb'PONG ' + token.encode() + rb'\r?\n')
    request('board status', rb'BOARD Zephyr 4\.5\.0 uptime_ms=[0-9]+ ip=[0-9.]+ net_error=0')
    request('board set 42', rb'VALUE 42\r?\n')
    request('board get', rb'VALUE 42\r?\n')
    request('board set 0', rb'VALUE 0\r?\n')
print(a.transport + ': PASS')
