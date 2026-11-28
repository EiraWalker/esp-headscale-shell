"""Verify that the installed Zephyr application is alive on its native USB serial port."""
import argparse
import re
import time
from pathlib import Path

import serial

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--port', default='COM3')
parser.add_argument('--log', type=Path, default=Path(__file__).with_name('runtime-serial.log'))
args = parser.parse_args()
pattern = re.compile(r'Zephyr ESP32-S3 USB OK seq=(\d+) uptime_ms=(\d+) version=(\S+)')
deadline = time.monotonic() + 22
previous = None
consecutive = 0
with args.log.open('w', encoding='utf-8') as log:
    while time.monotonic() < deadline:
        try:
            port = serial.Serial(port=None, baudrate=115200, timeout=0.5)
            port.dtr = False
            port.rts = False
            port.port = args.port
            with port:
                while time.monotonic() < deadline:
                    line = port.readline().decode('utf-8', errors='replace').strip()
                    if not line:
                        continue
                    print(line, flush=True)
                    print(line, file=log, flush=True)
                    match = pattern.fullmatch(line)
                    if not match:
                        continue
                    sequence = int(match[1])
                    uptime = int(match[2])
                    assert match[3].startswith('4.5.0'), match[3]
                    if previous and sequence == previous[0] + 1 and 900 <= uptime - previous[1] <= 1100:
                        consecutive += 1
                    else:
                        consecutive = 1
                    previous = (sequence, uptime)
                    if consecutive >= 3:
                        print(f'PASS: {consecutive} consecutive Zephyr heartbeats on {args.port}')
                        raise SystemExit(0)
        except serial.SerialException:
            time.sleep(0.5)
raise SystemExit(f'FAIL: no consecutive Zephyr heartbeats on {args.port}')
