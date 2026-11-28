"""Test direct Zephyr USB via a real Termux PTY, driven over the existing private ADB link."""
import argparse
import base64
import importlib
from queue import Empty, Queue
import secrets
import shlex
import subprocess
from pathlib import Path
from threading import Thread

PHONE = 'B6RC955DKNK7XCMF'
DEFAULT_ADB = '100.90.66.4:27184'
PREFIX = '/data/data/com.termux/files/usr'
HOME = '/data/data/com.termux/files/home'

REMOTE = r'''
import base64
import errno
import fcntl
import os
import pty
import re
import select
import subprocess
import sys
import termios
import time

mode, token, profile = sys.argv[1:]
prefix, home = os.environ['PREFIX'], os.environ['HOME']
fixture_mode = mode in ('fixture', 'provision-fixture')
provision_mode = mode in ('provision', 'provision-fixture')
broker = profile == 'broker'
if mode == 'fixture':
    fixture = r"import sys; print('zephyr> ', end='', flush=True); line=input(); print('PONG '+line.split()[-1], flush=True); print('zephyr> ',end='',flush=True); line=input(); print('BOARD Zephyr 4.5.0 uptime_ms=1 ip=0.0.0.0 net_error=0',flush=True)"
    if broker:
        fixture = r"""
import os, signal, sys, termios, tty
assert os.tcgetpgrp(0) == os.getpgrp()
tty.setraw(0)
state = termios.tcgetattr(0)
state[3] |= termios.ISIG
state[6][termios.VINTR] = b'\x1d'
termios.tcsetattr(0, termios.TCSANOW, state)
signal.signal(signal.SIGINT, lambda *_: sys.exit(0))
def recv():
    data = bytearray()
    while (v := os.read(0, 1)) != b'\r':
        if not v:
            raise SystemExit(2)
        data.extend(v)
    return bytes(data)
os.write(1,b'zephyr> ')
assert recv().startswith(b'board ping ')
os.write(1,b'PONG '+sys.argv[1].encode()+b'\r\nzephyr> ')
assert recv() == b'board status'
os.write(1,b'BOARD Zephyr 4.5.0 uptime_ms=1 ip=0.0.0.0 net_error=0\r\nzephyr> ')
signal.pause()
"""
    argv = [sys.executable, '-c', fixture]
    if broker:
        argv.append(token)
elif mode == 'provision-fixture':
    fixture = r"import sys; print('zephyr> ', end='', flush=True); assert input()=='board provision'; print('PROVISION READY',flush=True); assert len(bytes.fromhex(input()))==45; print('PROVISION accepted; credentials volatile',flush=True); print('BOARD TLS ready 192.0.2.3:2323',flush=True)"
    argv = [sys.executable, '-c', fixture]
else:
    argv = [prefix + '/bin/bash', '--noprofile', '--norc', '-c', 'zephyr-shell usb']
master, slave = pty.openpty()
def controlling_terminal():
    os.setsid()
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)
child = subprocess.Popen(argv, stdin=slave, stdout=slave, stderr=slave, cwd=home,
                         close_fds=True, preexec_fn=controlling_terminal)
os.close(slave)

def get(pattern, label, timeout=12):
    until = time.monotonic() + timeout
    global pending
    while time.monotonic() < until:
        if match := re.search(pattern, pending):
            captured = match.groups()
            del pending[:match.end()]
            return captured
        if not select.select([master], [], [], max(0, until - time.monotonic()))[0]:
            break
        try:
            part = os.read(master, 4096)
        except OSError as exc:
            if exc.errno == errno.EIO:
                break
            raise
        if not part:
            break
        pending.extend(part)
        if len(pending) > 8192:
            del pending[:-4096]
    # Recognize specific, nonsecret setup errors without logging terminal output.
    known = ((b'Approve Termux in USB Serial Bridge', 'Termux approval missing'),
             (b'No reply from the pinned broker UID', 'broker Binder unavailable'),
             (b'start or resume its foreground service', 'broker foreground service inactive'),
             (b'No supported USB serial device is attached', 'no supported USB device'),
             (b'grant Android USB access', 'USB access or enabled port missing'),
             (b'USB serial port is busy', 'USB serial port busy'))
    reason = next((name for message, name in known if message in pending), 'no recognized setup error')
    raise RuntimeError(label + ' not observed; child status=' + str(child.poll()) + '; ' + reason)

try:
    pending = bytearray()
    if not fixture_mode and not broker:
        get(rb'USB ready\.', 'USB stream readiness')
    get(rb'zephyr>\x20', 'Shell prompt')
    if provision_mode:
        line = sys.stdin.buffer.readline(180)
        frame = base64.b64decode(line.strip(), validate=True)
        del line
        if len(frame) < 43 or len(frame) != 2 + frame[0] + frame[1] + 32:
            raise RuntimeError('Invalid provisioning input length')
        os.write(master, b'board provision\r')
        get(rb'PROVISION READY', 'No-echo provisioning prompt')
        os.write(master, frame.hex().encode('ascii') + b'\r')
        del frame
        get(rb'PROVISION accepted', 'Provisioning acceptance')
        ip, = get(rb'BOARD TLS ready (\d+\.\d+\.\d+\.\d+):2323', 'Board DHCP and TLS readiness', 55)
        print('ZEPHYR_LAN_READY ' + ip.decode('ascii'), flush=True)
    else:
        os.write(master, b'board ping ' + token.encode('ascii') + b'\r')
        get(rb'PONG ' + token.encode('ascii') + rb'\r?\r?\n', 'Exact board reply')
        get(rb'zephyr>\x20', 'Prompt after ping')
        os.write(master, b'board status\r')
        ip, = get(rb'BOARD Zephyr 4\.5\.0 uptime_ms=[0-9]+ ip=([0-9.]+) net_error=-?[0-9]+', 'Live board status')
        if not fixture_mode:
            print('ZEPHYR_STATUS_IP ' + ip.decode('ascii'), flush=True)
        if mode == 'control':
            get(rb'zephyr>\x20', 'Prompt before control test')

            def state(command):
                os.write(master, command + b'\r')
                value, = get(rb'VALUE ([^\r\n]*)\r*\n', 'Volatile state response')
                get(rb'zephyr>\x20', 'Prompt after control command')
                return value

            saved = state(b'board get')
            if not re.fullmatch(rb'[A-Za-z0-9._ -]{1,63}', saved):
                raise RuntimeError('Original value cannot be replayed safely')
            competitor = subprocess.run([prefix + '/bin/usb-serial', 'open'], stdin=subprocess.DEVNULL,
                                         capture_output=True, timeout=13)
            if competitor.returncode != 1 or b'The USB serial port is busy.' not in competitor.stderr:
                raise RuntimeError('A second Termux process did not receive BUSY for the held port')
            if state(b'board get') != saved:
                raise RuntimeError('The original session did not survive the competing open')
            print('ZEPHYR_TERMUX_BUSY ' + token, flush=True)
            sample = b'usb ' + token.encode('ascii')
            try:
                if state(b'board set "' + sample + b'"') != sample or state(b'board get') != sample:
                    raise RuntimeError('Volatile USB state write was not read back')
            finally:
                if state(b'board set "' + saved + b'"') != saved or state(b'board get') != saved:
                    raise RuntimeError('Original board state was not restored')
            print('ZEPHYR_CONTROL_RESTORED ' + token, flush=True)
        if mode == 'lease':
            get(rb'zephyr>\x20', 'Prompt while lease held')
            print('LEASE_READY ' + token, flush=True)
            if not select.select([sys.stdin.buffer], [], [], 35)[0] or sys.stdin.buffer.readline(32).strip() != b'VERIFY':
                raise RuntimeError('Independent-client test was not confirmed before the timeout')
            again = token.encode('ascii') + b'-again'
            os.write(master, b'board ping ' + again + b'\r')
            get(rb'PONG ' + again + rb'\r?\r?\n', 'Termux still responsive after second-app attempt')
    if not fixture_mode or broker:
        os.write(master, b'\x1d')
    child.wait(timeout=4)
    if child.returncode != 0:
        raise RuntimeError('Expected clean shell client exit; got ' + str(child.returncode))
    print('ZEPHYR_USB_PTY_PASS ' + token, flush=True)
finally:
    os.close(master)
    if child.poll() is None:
        child.terminate()
        try:
            child.wait(timeout=2)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait(timeout=2)
'''


def verify_second_app(adb, cmd, token):
    ui = importlib.import_module('tablet-broker-ui')
    ui.identify()
    ui.launch(ui.PROBE)
    label = 'OPEN AND CLOSE SOLE GRANTED PORT AT 115200 8N1'
    for _ in range(4):
        visible = ui.package_nodes(ui.PROBE)
        if any(n.get('text') == label and n.get('focused') == 'true' and n.get('enabled') == 'true' for n in visible):
            break
        ui.shell('input keyevent KEYCODE_TAB')
    else:
        raise SystemExit('The exact independent OPEN control could not be focused')

    with subprocess.Popen(adb + [cmd], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as client:
        pending = Queue()

        def collect():
            for raw in client.stdout:
                pending.put(raw.decode('utf-8').strip())
            pending.put(None)

        Thread(target=collect, daemon=True).start()
        try:
            status = pending.get(timeout=18)
            marker = pending.get(timeout=5)
            if status is None or not status.startswith('ZEPHYR_STATUS_IP ') or marker != 'LEASE_READY ' + token:
                raise SystemExit('Termux did not establish a live lease for the independent app test')
            ui.shell('input keyevent KEYCODE_ENTER')
            if 'Broker status: 5' not in ui.texts(ui.package_nodes(ui.PROBE)):
                raise SystemExit('Second app did not receive BUSY on the leased port')
            client.stdin.write(b'VERIFY\n')
            client.stdin.flush()
            if pending.get(timeout=9) != 'ZEPHYR_USB_PTY_PASS ' + token or client.wait(timeout=5) != 0:
                raise SystemExit('Original Termux shell stopped responding or did not close cleanly')
            print('PASS: independent Probe got BUSY; the original Termux stream still answered and closed')
            ui.shell('input keyevent KEYCODE_ENTER')
            if not any('OPEN OK:' in text for text in ui.texts(ui.package_nodes(ui.PROBE))):
                raise SystemExit('Independent app did not open the port after Termux released it')
            print('PASS: independent Probe opened the port after Termux exited')
            print(status)
        except Empty as error:
            raise SystemExit('Timed out during live lease verification') from error
        finally:
            if client.poll() is None:
                client.stdin.close()
                try:
                    client.wait(timeout=7)
                except subprocess.TimeoutExpired:
                    client.kill()
                    client.wait(timeout=3)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--transport', default=DEFAULT_ADB)
    parser.add_argument('--serial', default=PHONE, choices=[PHONE, '2c692995'])
    parser.add_argument('--fixture', action='store_true', help='validate the harness and PTY, not board/USB')
    parser.add_argument('--broker', action='store_true', help='expect the generic broker raw stream, with no readiness marker')
    parser.add_argument('--provision-lan', action='store_true', help='send the existing Windows-sealed LAN settings into board RAM, via USB')
    parser.add_argument('--lease-probe', action='store_true', help='tablet only: concurrently exercise the installed independent Probe app')
    parser.add_argument('--control', action='store_true', help='test a reversible write to the board application state')
    a = parser.parse_args()
    if a.broker and a.fixture and a.provision_lan:
        parser.error('the generic broker PTY fixture exercises shell/exit only')
    if a.lease_probe and (a.fixture or a.provision_lan or not a.broker or a.serial != '2c692995'
                          or a.transport != '100.90.66.5:27184'):
        parser.error('--lease-probe requires the verified tablet bridge in live mode')
    if a.control and (a.fixture or a.provision_lan or a.lease_probe or not a.broker):
        parser.error('--control requires the generic broker in live mode')
    adb = ['adb', '-s', a.transport, 'shell', '-T']
    serial = subprocess.check_output(adb + ['getprop ro.serialno'], timeout=10).decode('ascii').strip()
    if serial != a.serial:
        raise SystemExit('Android device identity mismatch')
    token = 'pty-' + secrets.token_hex(8)
    mode = 'provision-fixture' if a.fixture and a.provision_lan else 'provision' if a.provision_lan else 'fixture' if a.fixture else 'live'
    if a.lease_probe:
        mode = 'lease'
    if a.control:
        mode = 'control'
    frame = b''
    if a.provision_lan:
        if a.fixture:
            ssid, wifi, psk = b'lab', b'fixture0', bytes(range(32))
        else:
            c = importlib.import_module('zephyr-board').read_credentials()
            ssid, wifi, psk = c['ssid'].encode('utf-8'), c['password'].encode('utf-8'), bytes.fromhex(c['psk'])
            del c
        if not (1 <= len(ssid) <= 31 and 8 <= len(wifi) <= 63 and len(psk) == 32):
            raise SystemExit('Invalid Wi-Fi configuration lengths')
        frame = bytes([len(ssid), len(wifi)]) + ssid + wifi + psk
    script = base64.b64encode(REMOTE.encode('ascii')).decode('ascii')
    cmdline = [f'PREFIX={PREFIX}', f'HOME={HOME}', f'PATH={PREFIX}/bin:/system/bin',
               'TERM=xterm-256color', PREFIX + '/bin/python3', '-c',
               'import base64;exec(base64.b64decode(' + repr(script) + '))', mode, token,
               'broker' if a.broker else 'legacy']
    cmd = 'run-as com.termux env ' + shlex.join(cmdline) + '; rc=$?; exit "$rc"'
    if a.lease_probe:
        verify_second_app(adb, cmd, token)
        return
    stream = base64.b64encode(frame) + b'\n' if a.provision_lan else b''
    result = subprocess.run(adb + [cmd], input=stream, capture_output=True, timeout=88)
    if result.returncode:
        diagnostics = [line for line in result.stderr.decode('utf-8', errors='replace').splitlines()
                       if line.startswith('RuntimeError:') and 'not observed;' in line]
        raise SystemExit('Termux PTY failed (exit ' + str(result.returncode) + ')' +
                         (': ' + diagnostics[-1] if diagnostics else '.'))
    lines = result.stdout.decode('utf-8').splitlines()
    if ('ZEPHYR_USB_PTY_PASS ' + token) not in lines:
        raise SystemExit('Expected authenticated PTY test receipt not found')
    if a.control:
        if not all(marker + token in lines for marker in ('ZEPHYR_CONTROL_RESTORED ', 'ZEPHYR_TERMUX_BUSY ')):
            raise SystemExit('Expected BUSY and board state write/read/restore receipts not found')
        print('PASS: second Termux process received BUSY; original USB session remained usable')
        print('PASS: volatile state was changed, read back, and restored over Termux USB')
    if a.provision_lan:
        from ipaddress import IPv4Address
        replies = [line.removeprefix('ZEPHYR_LAN_READY ') for line in lines if line.startswith('ZEPHYR_LAN_READY ')]
        if len(replies) != 1:
            raise SystemExit('Board address receipt was missing or ambiguous')
        address = IPv4Address(replies[0])
        if not a.fixture:
            from pathlib import Path
            status_path = Path(__file__).resolve().parent / 'shell-private' / 'last-ip.txt'
            status_path.write_text(str(address) + '\n', encoding='ascii')
        print(f'{"Fixture only" if a.fixture else "Board LAN ready over USB"}: {address}:2323')
        return
    print('Fixture only: Android Termux PTY fixture passed.' if a.fixture else 'Real board: one-command USB Shell prompt, nonce reply, board status and clean exit passed.')
    if not a.fixture:
        status = next((line for line in lines if line.startswith('ZEPHYR_STATUS_IP ')), None)
        if status:
            print(status)


if __name__ == '__main__':
    main()
