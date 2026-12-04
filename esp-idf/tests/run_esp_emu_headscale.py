#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Prove native ESP32-S3 enrollment against an isolated HTTPS Headscale server."""
from argparse import ArgumentParser
from collections import Counter
from contextlib import ExitStack, contextmanager, nullcontext
import errno
import hashlib
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import struct
import subprocess as sp
import threading
import time

from run_esp_emu_lan import FATAL, GUEST, PASSWORD, READY, SSID, SUBNET, digest
from test_lan_wire import KEY

DOMAIN = 'zephyr-headscale.test'
LOGIN = f'https://{DOMAIN}'
GATEWAY = '10.77.29.1'
IP_PREFIX = ipaddress.ip_network('100.70.0.0/24')
DERP_REGION = 'zephyrlab'
DERP_FILTER = 'esp32_derp_fixture'


def namespace_check(parent_namespace, *, tap):
    links = json.loads(sp.check_output(['ip', '-j', 'link', 'show'], timeout=5))
    names = {link['ifname'] for link in links}
    expected = ({'lo', 'tap0'},) if tap else ({'lo'}, {'lo', 'lab0'})
    if (not re.fullmatch(r'net:\[\d+\]', parent_namespace) or names not in expected or
            os.readlink('/proc/self/ns/net') == parent_namespace or
            any(json.loads(sp.check_output(['ip', family, '-j', 'route', 'show', 'default'], timeout=5))
                for family in ('-4', '-6'))):
        raise RuntimeError('requires private namespace, only fixture interfaces, and no default route')
    if tap:
        links = json.loads(sp.check_output(['ip', '-d', '-j', 'link', 'show', 'dev', 'tap0'], timeout=5))
        addresses = json.loads(sp.check_output(['ip', '-4', '-j', 'addr', 'show', 'dev', 'tap0'], timeout=5))
        loopback = json.loads(sp.check_output(['ip', '-4', '-j', 'addr', 'show', 'dev', 'lo'], timeout=5))
        info = links[0].get('linkinfo', {}) if len(links) == 1 else {}
        if (info.get('info_kind') != 'tun' or info.get('info_data', {}).get('type') != 'tap' or len(addresses) != 1 or
                {(a['local'], a['prefixlen']) for a in addresses[0]['addr_info']} != {(GATEWAY, 24)} or
                len(loopback) != 1 or ('8.8.8.8', 32) not in
                {(a['local'], a['prefixlen']) for a in loopback[0]['addr_info']}):
            raise RuntimeError('requires private TAP gateway and local synthetic DHCP DNS address')


@contextmanager
def relay_only(parent_namespace):
    namespace_check(parent_namespace, tap=True)

    def nft(*args, **kwargs):
        return sp.run(['nft', *args], check=True, capture_output=True, text=True, timeout=8, **kwargs).stdout

    def tables():
        return [item['table'] for item in json.loads(nft('-j', 'list', 'tables'))['nftables'] if 'table' in item]

    # Never install, replace, or clear policy in any nonempty ruleset.
    if tables():
        raise RuntimeError('requires an empty nftables ruleset in the private TAP namespace')
    nft('-f', '-', input=f'''create table inet {DERP_FILTER}
    table inet {DERP_FILTER} {{
      chain tap_input {{
        type filter hook input priority 0; policy accept;
        iifname "tap0" udp dport {{ 53, 67, 123, 3478 }} accept
        iifname "tap0" meta l4proto udp counter drop
      }}
      chain tap_output {{
        type filter hook output priority 0; policy accept;
        oifname "tap0" udp sport {{ 53, 67, 123, 3478 }} accept
        oifname "tap0" meta l4proto udp counter drop
      }}
    }}''')

    def drops():
        rules = json.loads(nft('-j', 'list', 'table', 'inet', DERP_FILTER))['nftables']
        counters = {rule['chain']: expr['counter'] for item in rules if (rule := item.get('rule'))
                    for expr in rule['expr'] if 'counter' in expr}
        assert set(counters) == {'tap_input', 'tap_output'}
        return counters

    try:
        assert all(c['packets'] == 0 for c in drops().values())
        yield drops
    finally:
        nft('delete', 'table', 'inet', DERP_FILTER)
        if tables():
            raise RuntimeError('nftables ruleset did not return to its initial empty state')


@contextmanager
def owned(argv, log, *, stdin=None, env=None):
    output = log.open('xb') if isinstance(log, Path) else nullcontext(log)
    with output as f, sp.Popen(argv, stdin=stdin, stdout=f, stderr=sp.STDOUT, env=env) as proc:
        try:
            yield proc
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except sp.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)


def respond_dns(query):
    if len(query) < 17 or query[2] & 0x80 or query[4:6] != b'\0\1':
        return b''
    pos = 12
    labels = []
    while pos < len(query) and query[pos]:
        length = query[pos]
        pos += 1
        if length > 63 or pos + length >= len(query):
            return b''
        labels.append(query[pos:pos + length].lower())
        pos += length
    if pos + 5 > len(query):
        return b''
    name = b'.'.join(labels)
    qtype, qclass = struct.unpack_from('!HH', query, pos + 1)
    known = name in (DOMAIN.encode(), b'pool.ntp.org')
    answer = (b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 30, 4) + socket.inet_aton(GATEWAY)
              if known and (qtype, qclass) == (1, 1) else b'')
    return (query[:2] + struct.pack('!HHHHH', 0x8180 if known else 0x8183, 1, bool(answer), 0, 0)
            + query[12:pos + 5] + answer)


def respond_ntp(query):
    if len(query) < 48 or query[0] & 0x7 != 3:
        return b''
    unix_now = time.time()
    timestamp = struct.pack('!II', int(unix_now) + 2208988800, int((unix_now % 1) * 2**32))
    return b'\x24\x01\x06\xec' + b'\0' * 8 + b'LOCL' + timestamp + query[40:48] + timestamp * 2


def udp_fixture(stack, host, port, callback, counts):
    sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
    sock.bind((host, port))
    sock.settimeout(0.2)
    stop = threading.Event()
    counts[port] = 0

    def serve():
        while not stop.is_set():
            try:
                data, peer = sock.recvfrom(512)
                answer = callback(data)
                if answer:
                    counts[port] += 1
                    sock.sendto(answer, peer)
            except TimeoutError:
                continue

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()

    def finish():
        stop.set()
        thread.join(timeout=1)

    stack.callback(finish)


def observe_tap(stack, out):
    """Record only L2/L3 tuple counts inside the disposable lab, no payloads."""
    family = getattr(socket, 'AF_PACKET')
    outgoing = getattr(socket, 'PACKET_OUTGOING')
    sock = stack.enter_context(socket.socket(family, socket.SOCK_RAW, socket.htons(3)))
    sock.bind(('tap0', 3))
    sock.settimeout(0.2)
    stop = threading.Event()
    counts = Counter()

    def observe():
        while not stop.is_set():
            try:
                b, source = sock.recvfrom(96)
            except TimeoutError:
                continue
            direction = 'host->guest' if source[2] == outgoing else 'guest->host'
            if len(b) >= 42 and b[12:14] == b'\x08\x06':
                counts[(direction, 'arp', str(b[21]), socket.inet_ntoa(b[28:32]),
                        socket.inet_ntoa(b[38:42]))] += 1
            if len(b) >= 34 and b[12:14] == b'\x08\x00':
                proto = b[23]
                offset = 14 + (b[14] & 15) * 4
                fields = struct.unpack_from('!HH', b, offset) if proto in (6, 17) and len(b) >= offset + 4 else ()
                if proto == 17 and 51820 in fields and len(b) >= offset + 14:
                    mark = b[offset + 8:offset + 12]
                    if b[offset + 8:offset + 14] == b'TS\xf0\x9f\x92\xac':
                        kind = 'disco'
                    elif mark[0] in (1, 2, 3, 4) and mark[1:] == b'\0\0\0':
                        kind = f'wg-{mark[0]}'
                    else:
                        kind = 'other'
                    fields += (kind,)
                counts[(direction, str(proto), socket.inet_ntoa(b[26:30]), socket.inet_ntoa(b[30:34]), *fields)] += 1

    thread = threading.Thread(target=observe, daemon=True)
    thread.start()

    def finish():
        stop.set()
        thread.join(timeout=1)
        assert not thread.is_alive()
        out.write_text(json.dumps([{'flow': k, 'packets': v} for k, v in counts.items()], indent=2) + '\n')

    stack.callback(finish)


def write_config(state, tls_cert, tls_key, host):
    cfg = state / 'headscale.yaml'
    cfg.write_text(f'''server_url: {LOGIN}
listen_addr: {host}:443
tls_cert_path: {tls_cert}
tls_key_path: {tls_key}
metrics_listen_addr: 127.0.0.1:0
unix_socket: {state / 'h.sock'}
noise:
  private_key_path: {state / 'noise.key'}
prefixes:
  v4: {IP_PREFIX}
  v6: fd7a:115c:a1e0:7e00::/64
  allocation: sequential
database:
  type: sqlite
  sqlite:
    path: {state / 'db.sqlite'}
dns:
  magic_dns: false
  override_local_dns: false
derp:
  server:
    enabled: true
    region_id: 999
    region_code: {DERP_REGION}
    region_name: Zephyr isolated lab
    verify_clients: true
    automatically_add_embedded_derp_region: true
    stun_listen_addr: {host}:3478
    private_key_path: {state / 'derp.key'}
  urls: []
  paths: []
  auto_update_enabled: false
disable_check_updates: true
log:
  level: warn
''', encoding='utf-8')
    return cfg


def wait_for(label, cb, seconds=35):
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        value = cb()
        if value:
            return value
        time.sleep(0.15)
    raise RuntimeError(f'timed out waiting for {label}')


def secure_ready(proc, ca, host):
    if proc.poll() is not None:
        raise RuntimeError('Headscale exited before readiness, see headscale.log')
    try:
        with socket.create_connection((host, 443), timeout=1) as s:
            with ssl.create_default_context(cafile=str(ca)).wrap_socket(s, server_hostname=DOMAIN) as peer:
                return peer.version()
    except OSError:
        return False


def marker(proc, serial, needle, timeout=35, *, after=0):
    def scan():
        data = serial.read_bytes()
        if proc.poll() is not None or FATAL.search(data):
            raise RuntimeError(f'emulated application stopped unexpectedly: {serial}')
        data = data[after:]
        match = needle.search(data) if isinstance(needle, re.Pattern) else needle in data
        return data if match else None
    return wait_for(f'{needle!r} in {serial}', scan, timeout)


def feed(proc, data):
    assert proc.stdin is not None
    for i in range(0, len(data), 16):
        proc.stdin.write(data[i:i + 16])
        proc.stdin.flush()
        time.sleep(0.12)


def provision(proc, serial, frame):
    feed(proc, b'board provision\n')
    marker(proc, serial, b'PROVISION READY')
    feed(proc, frame.hex().encode() + b'\n')
    output = marker(proc, serial, READY)
    assert b'PROVISION accepted; credentials volatile' in output
    assert frame.hex().encode() not in output, 'Wi-Fi frame was echoed'


def native_command(proc, serial, line, reply, timeout=15):
    offset = serial.stat().st_size
    feed(proc, line + b'\n')
    return marker(proc, serial, reply, timeout, after=offset)


def native_sta(proc, serial, address):
    deadline = time.monotonic() + 45
    term = b' ipv4=' + address + b' '
    while time.monotonic() < deadline:
        response = native_command(proc, serial, b'board net', re.compile(rb'NET state=[^\r\n]+\r?\n'))
        if term in response:
            return
        time.sleep(0.5)
    raise RuntimeError(f'native Wi-Fi did not report IPv4 {address.decode()}')


def provision_native(proc, serial, token):
    native_command(proc, serial, b'headscale login-server http://invalid.test', b'Invalid network configuration')
    native_command(proc, serial, f'wifi connect "{SSID}"'.encode(), b'Wi-Fi password (hidden')
    native_command(proc, serial, PASSWORD.encode(), b'Network request queued')
    native_sta(proc, serial, GUEST.encode())
    native_command(proc, serial, f'headscale login-server {LOGIN}'.encode(), b'Network request queued')
    native_command(proc, serial, b'headscale authkey', b'Headscale PreAuthKey (hidden)')
    native_command(proc, serial, token.encode(), b'Network request queued')
    native_command(proc, serial, b'headscale up', b'Network request queued')


def check_native_lifecycle(proc, serial, vpn):
    native_command(proc, serial, b'wifi status', b'Wi-Fi: connected;')
    native_command(proc, serial, b'headscale status', b'legacy listener policy=closed')
    native_command(proc, serial, b'headscale peers',
                   re.compile(rb'(?:No known Tailnet peers|No Tailnet peers observed in the current session)'))
    scan = native_command(proc, serial, b'wifi scan', re.compile(rb'Wi-Fi scan:[^\r\n]+\r?\n'), timeout=25)
    expected_ap = rb'Wi-Fi AP "%s" RSSI=-\d+ dBm channel=\d+ auth=WPA2-PSK' % re.escape(SSID.encode())
    ap = re.search(expected_ap, scan)
    ack = scan.find(b'Network request queued\r\nesp-idf> ')
    assert ap, 'scan did not report the virtual AP and its radio details'
    assert 0 <= ack < ap.start() < scan.index(b'Wi-Fi scan: '), 'scan notices did not follow the USB acknowledgement'
    assert b'Wi-Fi scan: complete; 1/1 APs shown' in scan
    native_sta(proc, serial, GUEST.encode())
    native_command(proc, serial, b'headscale down', b'Network request queued')
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        response = native_command(proc, serial, b'headscale status', re.compile(rb'Headscale:[^\r\n]+\r?\n'))
        if b'Headscale: down' in response:
            break
        time.sleep(0.5)
    else:
        raise RuntimeError('headscale down did not reach the down state')
    address = f'BOARD TAILNET address {vpn}'.encode()
    native_command(proc, serial, b'headscale reconnect', address, timeout=65)
    native_command(proc, serial, b'wifi disconnect', b'Network request queued')
    native_sta(proc, serial, b'0.0.0.0')
    # Check again after the old periodic reconnect interval.
    time.sleep(6)
    response = native_command(proc, serial, b'board net', re.compile(rb'NET state=[^\r\n]+\r?\n'))
    assert b' ipv4=0.0.0.0 ' in response, 'STA automatically reconnected after manual disconnect'
    native_command(proc, serial, b'wifi status', b'Wi-Fi: disconnected (auto-retry disabled)')
    offset = serial.stat().st_size
    native_command(proc, serial, b'wifi reconnect', b'Network request queued')
    native_sta(proc, serial, GUEST.encode())
    marker(proc, serial, address, timeout=65, after=offset)


def check_native_peers(proc, serial, peers):
    row = (rb'(?m)^%s "[^\r\n]+" control=(?:online|offline|unknown) DISCO-direct=(?:trusted|unconfirmed) '
           rb'DERP-home=(?:\d+|unknown)(?:; DERP fallback requested)?\r?$')
    expected = [re.compile(row % re.escape(str(ip).encode())) for ip, _, _ in peers.values()]

    def observed():
        response = native_command(proc, serial, b'headscale peers',
                                  re.compile(rb'(?:Known Tailnet peers \([^\r\n]+\):|No known Tailnet peers)\r?\n'
                                             rb'(?:[^\r\n]*\r?\n)*?esp-idf> '))
        return all(pattern.search(response) for pattern in expected)

    wait_for('both enrolled peers in USB Headscale status', observed, seconds=25)
    print('USB Headscale peers PASS: both known addresses and available connection metadata', flush=True)


def recv_exact(conn, n):
    data = bytearray()
    while len(data) < n:
        chunk = conn.recv(n - len(data))
        if not chunk:
            raise ConnectionError('unexpected EOF while reading fixed-size data')
        data.extend(chunk)
    return bytes(data)


def require_quiet(conn, *, interval=0.35):
    """Quiet is a live socket with no more bytes, not EOF or reset."""
    prior = conn.gettimeout()
    conn.settimeout(interval)
    try:
        extra = conn.recv(1)
    except TimeoutError:
        return
    except ConnectionResetError as exc:
        raise AssertionError('MSH closed before the quiet window completed') from exc
    finally:
        conn.settimeout(prior)
    assert not extra, f'MSH sent extra data after the expected response: {extra!r}'
    raise AssertionError('MSH closed before the quiet window completed')


@contextmanager
def peer_socket(proxy_port, vpn, dst_port, timeout=10):
    with socket.create_connection(('127.0.0.1', proxy_port), timeout=timeout) as conn:
        conn.sendall(b'\x05\x01\x00')
        assert recv_exact(conn, 2) == b'\x05\x00'
        conn.sendall(b'\x05\x01\x00\x01' + vpn.packed + struct.pack('!H', dst_port))
        version, status, reserved, family = recv_exact(conn, 4)
        assert (version, reserved) == (5, 0)
        if status:
            yield status, conn
            return
        assert family in (1, 4)
        recv_exact(conn, (4 if family == 1 else 16) + 2)
        yield status, conn


def through_peer(proxy_port, vpn, dst_port, payload, want, *, timeout=10):
    with peer_socket(proxy_port, vpn, dst_port, timeout) as (status, conn):
        if status:
            return status, b''
        data = bytearray()
        try:
            conn.sendall(payload)
            while len(data) < 8192:
                part = conn.recv(2048)
                if not part:
                    return status, bytes(data)
                data.extend(part)
                if want and want in data:
                    return status, bytes(data)
        except ConnectionResetError:
            return status, bytes(data)
        raise RuntimeError('SOCKS response exceeded bound')


def check_overlay(allowed, denied, vpn):
    token = 'native-' + secrets.token_hex(6)
    ping = f'board ping {token}x\b\r\n'.encode()
    pong = f'PONG {token}\r\n'.encode()
    head = b'GET / HTTP/1.1\r\nHost: embedded.test\r\nConnection: close\r\n\r\n'
    health = head.replace(b'GET / ', b'GET /healthz ')
    for port, payload, expected in ((23, ping, pong), (80, health, b'{"status":"ok"}'),
                                    (80, head, b'<a href=/healthz>Health</a>')):
        code, response = through_peer(allowed, vpn, port, payload, expected)
        assert not code and expected in response, (port, code, response)
        if port == 23:
            assert b'esp-idf> ' in response, 'missing native ESP-IDF Telnet prompt'
    print('Allowed peer received native Telnet PONG and HTTP page/health over WireGuard', flush=True)
    denied_results = {}
    for port, payload in ((23, ping), (80, health)):
        code, response = through_peer(denied, vpn, port, payload, None)
        assert not code and not response, (port, code, response)
        denied_results[port] = 'TCP accepted, service returned no application bytes'
    print('Other Tailnet peer reached TCP but was denied application traffic', flush=True)
    return denied_results


def check_tailnet_admin(proxy, vpn):
    def read_reply(conn, needle):
        data = bytearray()
        end = time.monotonic() + 28
        while needle not in data and len(data) < 8192 and time.monotonic() < end:
            conn.settimeout(max(0.01, end - time.monotonic()))
            part = conn.recv(512)
            if not part:
                break
            data.extend(part)
        assert needle in data, f'Tailnet admin reply did not contain {needle!r}'
        return data

    with peer_socket(proxy, vpn, 23) as (status, conn):
        assert not status
        read_reply(conn, b'esp-idf> ')
        conn.sendall(b'board --help\r\n')
        help_text = read_reply(conn, b'ble - Arm BLE shell pairing')
        assert b'msh - Start no-echo' in help_text
        conn.sendall(b'wifi status\r\n')
        read_reply(conn, b'Wi-Fi: connected;')
        conn.sendall(b'headscale status\r\n')
        read_reply(conn, f'Tailnet IPv4={vpn};'.encode())
        conn.sendall(b'headscale authkey\r\n')
        read_reply(conn, b'Headscale PreAuthKey (hidden): ')
        conn.sendall(b'lab-test-cancelled-value\x03')
        response = read_reply(conn, b'Network input cancelled\r\nesp-idf> ')
        assert b'lab-test-cancelled-value' not in response, 'Tailnet hidden input was echoed'
        conn.sendall(b'wifi scan\r\n')
        scan = read_reply(conn, b'Wi-Fi scan: complete; 1/1 APs shown')
        ap = re.search(rb'Wi-Fi AP "%s" RSSI=-\d+ dBm channel=\d+ auth=WPA2-PSK' % re.escape(SSID.encode()), scan)
        ack = scan.find(b'Network request queued\r\nesp-idf> ')
        assert ap and 0 <= ack < ap.start(), 'missing scan acknowledgement or peer-specific results'
    print('Tailnet admin PASS: help parity, live status, hidden input and asynchronous Wi-Fi scan', flush=True)


def check_control_restart(out, stack, emu, serial, hs, prefix, ca, env, peers, vpn, invoke):
    """Restart only the owned control server; leave STA and both clients running."""
    proxy = peers['allowed'][1]
    original = json.loads(invoke('nodes', 'list', '-o', 'json'))
    identity = {n['name']: (n['id'], n['ip_addresses']) for n in original}
    assert b'via 10.77.29.2:51820' in (out / 'peer-ping.log').read_bytes(), 'missing direct UDP baseline'
    with peer_socket(proxy, vpn, 23) as (status, conn):
        assert not status
        nonce = 'before-restart-' + secrets.token_hex(6)
        expected = f'PONG {nonce}\r\n'.encode()
        conn.sendall(f'board ping {nonce}\r\n'.encode())
        pending = bytearray()
        while expected not in pending and len(pending) < 4096:
            block = conn.recv(256)
            if not block:
                break
            pending.extend(block)
        assert expected in pending
        offset = serial.stat().st_size
        assert hs.poll() is None
        start = time.monotonic()
        hs.terminate()
        hs.wait(timeout=8)
        with socket.socket() as control:
            control.settimeout(2)
            assert control.connect_ex((GATEWAY, 443)) == errno.ECONNREFUSED, 'expected closed control/relay socket'
        marker(emu, serial, b'Reconnecting in ', timeout=40, after=offset)
        conn.settimeout(5)
        # Drain already buffered prompt bytes; reset/EOF must follow while
        # Headscale is still stopped, even though the direct UDP path is up.
        for _ in range(16):
            try:
                if not conn.recv(256):
                    break
            except ConnectionResetError:
                break
        else:
            raise AssertionError('pre-outage Telnet socket remained live')
        closed_after_ms = round((time.monotonic() - start) * 1000)
        during_outage = {}
        for port in (23, 80):
            try:
                with peer_socket(proxy, vpn, port, timeout=2) as (status, _):
                    assert status, f'new overlay TCP/{port} was accepted while Headscale was stopped'
                    during_outage[port] = f'SOCKS rejection {status}'
            except TimeoutError:
                during_outage[port] = 'connection attempt timed out'
        check_sta_isolation()

        # Use the same database, keys and HTTPS identity, not a fresh node.
        restarted = stack.enter_context(owned(prefix + ['serve'], out / 'headscale-restart.log', env=env))
        wait_for('restarted trusted HTTPS server', lambda: secure_ready(restarted, ca, GATEWAY))
        marker(emu, serial, f'BOARD TAILNET address {vpn}\r\n'.encode(), timeout=70, after=offset)
        marker(emu, serial, b'Tailnet Telnet/HTTP listeners ready', timeout=15, after=offset)
        assert b'Project name:' not in serial.read_bytes()[offset:], 'unexpected guest reboot'
        check_overlay(proxy, peers['denied'][1], vpn)
        check_sta_isolation()
        current = json.loads(invoke('nodes', 'list', '-o', 'json'))
        assert identity == {n['name']: (n['id'], n['ip_addresses']) for n in current}, 'node identity or address changed'
        print('Same-boot control restart: old Telnet closed, same nodes and fresh Telnet/HTTP recovered', flush=True)
    return {'control_and_embedded_derp_restarted': True, 'sta_tcp_2323_during_outage': True,
            'old_telnet_closed': True, 'old_telnet_close_observed_ms': closed_after_ms,
            'new_tcp_while_control_stopped': during_outage,
            'same_node_records_and_ips': True, 'fresh_telnet_http': True,
            'elapsed_ms': round((time.monotonic() - start) * 1000)}


def check_sta_isolation():
    sta = '10.77.29.2'
    for port in (23, 80, 2324):
        try:
            with socket.create_connection((sta, port), timeout=3):
                raise AssertionError(f'STA unexpectedly accepted TCP/{port}')
        except ConnectionRefusedError:
            pass
    with socket.create_connection((sta, 2323), timeout=3):
        pass  # Positive control: routing to the board works via this interface.
    print('Virtual STA refuses TCP/23, /80 and /2324 while TCP/2323 is reachable', flush=True)


def check_msh(emu, serial, board, replay, fixture, peers, vpn, *, uart=None, observe=None):
    allowed, denied = (peers[name][1] for name in ('allowed', 'denied'))
    port = 2324
    security_sessions = []
    listener_evidence = {}

    def record_listener(phase, *, raw_open):
        if observe is not None:
            listener_evidence[phase] = verify_listener_snapshot(observe(phase), vpn, raw_open=raw_open)

    def raw_closed():
        with peer_socket(allowed, vpn, port, timeout=3) as (status, _):
            # Tailscale userspace SOCKS may report refusal as general failure.
            # Host/network unreachable or policy denied are not closure evidence.
            assert status in (0, 1, 5), f'cannot determine TCP/2324 state: SOCKS status {status}'
            return status

    def closed_phase(phase, *, wait=False):
        status = wait_for(phase, raw_closed, seconds=5) if wait else raw_closed()
        assert status, f'TCP/2324 accepted a connection during {phase}'
        # A proxy failure must not look like a closed board port: prove that
        # this same node can reach another service at the same VPN address.
        want = b'{"status":"ok"}'
        request = b'GET /healthz HTTP/1.1\r\nHost: embedded.test\r\nConnection: close\r\n\r\n'
        code, body = through_peer(allowed, vpn, 80, request, want, timeout=3)
        assert code == 0 and want in body, f'VPN path not proven live during {phase}'
        record_listener(phase, raw_open=False)

    closed_phase('before-arm')

    def usb_arm():
        start = serial.stat().st_size
        feed(emu, b'board msh\n')
        marker(emu, serial, b'MSH READY', after=start)
        frame = board.msh_frame(replay.target.address, 'public', not replay.secure).hex().encode()
        feed(emu, frame + b'\n')
        output = marker(emu, serial, b'MSH accepted; waiting for BLE', after=start)
        assert frame not in output
        if not replay.secure:
            replay.run(replay.ready)
            return
        output = marker(emu, serial, replay.passkey_marker, timeout=15, after=start)
        codes = replay.passkey_marker.findall(output)
        assert len(codes) == 1, 'expected a fresh USB passkey for this arm'
        closed_phase(f'passkey-{len(security_sessions) + 1}')
        proof = replay.run(replay.enter_passkey, int(codes[0]))
        security_sessions.append({**proof, 'tcp_closed_before_authentication': True})

    def require_closed(conn):
        try:
            assert conn.recv(1) == b'', 'closed MSH connection sent unexpected data'
        except ConnectionResetError:
            pass

    def raw_listening():
        with peer_socket(denied, vpn, port) as (status, conn):
            if status:
                return False
            conn.sendall(b'not-authorized\r')
            require_closed(conn)
            return True


    def probe_busy_owner():
        with peer_socket(allowed, vpn, port) as (status, extra):
            assert not status, 'busy rejection must exercise a real second TCP connection'
            extra.sendall(b'not-the-owner\r')
            require_closed(extra)

    def rearm_live(old, live_uart):
        replay.run(replay.advertise_again)
        usb_arm()
        wait_for('second TCP/2324 listener', raw_listening, seconds=8)
        record_listener('armed-2', raw_open=True)
        try:
            old.sendall(b'stale-socket\r')
        except ConnectionError:
            pass
        require_closed(old)
        replay.run(replay.expect_input, b'')
        fresh = b'help\r'
        with peer_socket(allowed, vpn, port) as (status, new):
            assert not status, 'new socket failed after rearm'
            new.sendall(fresh)
            gatt = replay.run(replay.expect_input, fresh)
            uart_output = live_uart.cycle(gatt, 200)
            assert uart_output == dict((name, reply) for name, _, reply in fixture)['next-command']
            replay.run(replay.emit, uart_output)
            assert recv_exact(new, len(uart_output)) == uart_output
            require_quiet(new)
            # Disconnect from the TCP end this time and require real BLE teardown.
        replay.run(replay.wait_for_disconnect)
        closed_phase('tcp-disconnected', wait=True)
        return {'old_socket_denied': True, 'second_tcp_closed_ble': True,
                'tcp_to_ffe1_sha256': hashlib.sha256(fresh).hexdigest(),
                'ffe2_to_tcp_sha256': hashlib.sha256(uart_output).hexdigest()}

    usb_arm()
    wait_for('TCP/2324 draining unauthorized peer', raw_listening, seconds=8)
    record_listener('armed-1', raw_open=True)
    replay.run(replay.expect_input, b'')
    check_sta_isolation()
    wire_in, wire_out = bytearray(), bytearray()
    completed = []
    rearm = None
    steps = list(fixture)
    if uart is not None:
        from run_msh_source import STEPS
        settle = {name: int(seconds.replace('.', '')) for name, _, seconds in STEPS}
        novel = b'air z' + secrets.token_hex(3).encode('ascii') + b'\r'
        steps.append(('live-novel', novel, None))
        settle['live-novel'] = 300
    else:
        settle = {}
    with peer_socket(allowed, vpn, port) as (status, conn):
        assert not status, f'allowed TCP/2324 failed: SOCKS status {status}'
        for name, payload, expected in steps:
            if name == 'live-novel':
                probe_busy_owner()
                replay.run(replay.expect_input, bytes(wire_in))
            offset = len(wire_in)
            if payload:
                conn.sendall(payload)
                wire_in.extend(payload)
            gatt = replay.run(replay.expect_input, bytes(wire_in))
            if uart is None:
                assert expected is not None
                uart_output = expected
            else:
                uart_output = uart.cycle(gatt[offset:], settle[name])
                if expected is None:
                    assert uart_output.startswith(payload[:-1] + b'\r\n')
                    assert b'air: unknown subcommand\r\n' in uart_output and uart_output.endswith(b'msh >')
                else:
                    assert uart_output == expected, f'live USART1 differs from release capture: {name}'
            if uart_output:
                replay.run(replay.emit, uart_output)
                actual = recv_exact(conn, len(uart_output))
                assert actual == uart_output, f'Tailnet TCP/2324 changed MSH output: {name}'
                wire_out.extend(actual)
            else:
                require_quiet(conn)
            completed.append({'step': name, 'tcp_to_ffe1': len(payload), 'ffe2_to_tcp': len(uart_output)})
        replay.run(replay.expect_input, bytes(wire_in))
        require_quiet(conn)
        replay.run(replay.disconnect)
        require_closed(conn)
        closed_phase('ble-disconnected', wait=True)
        if uart is not None:
            rearm = rearm_live(conn, uart)
            rearm['busy_allowed_peer_denied'] = True

    marker(emu, serial, b'Tailnet Telnet/HTTP listeners ready')  # Also re-check guest liveness.
    mode = 'live Blue Pill USART1' if uart is not None else 'Renode UART capture replay'

    return {'ble_security': 'authenticated LE Secure Connections' if replay.secure else 'explicit insecure lab opt-in',
            'ble_security_sessions': security_sessions, 'listener_snapshots': listener_evidence, 'steps': completed,
            'uart_source': mode,
            'rearm': rearm,
            'tcp_to_ffe1_sha256': hashlib.sha256(wire_in).hexdigest(),
            'ffe2_to_tcp_sha256': hashlib.sha256(wire_out).hexdigest(),
            'denied_peer': 'closed without bytes or UART writes', 'sta_2324': 'refused while armed',
            'lifecycle': 'closed before USB arm and again after BLE disconnect'}


def new_peers(args, stack, enroll_key, env, host):
    assert {r[4][0] for r in socket.getaddrinfo(DOMAIN, 443, socket.AF_INET)} == {host}
    cli = args.tailscale.resolve(strict=True)
    daemon = cli.with_name('tailscaled').resolve(strict=True)
    state = args.state.resolve()
    peers = {}
    for name in ('allowed', 'denied'):
        sock = state / f'{name[0]}.sock'
        run_cli = [str(cli), '--socket', str(sock)]
        with socket.socket() as reserve:
            reserve.bind(('127.0.0.1', 0))
            proxy_port = reserve.getsockname()[1]
        data_dir = state / name
        data_dir.mkdir()
        proc = stack.enter_context(owned([str(daemon), '--tun=userspace-networking', '--port=0',
                                          f'--statedir={data_dir}', f'--socket={sock}',
                                          f'--state={data_dir / "tailscaled.state"}',
                                          f'--socks5-server=127.0.0.1:{proxy_port}'],
                                         args.out / f'{name}.log', env=env))
        wait_for(name + ' daemon socket', lambda: proc.poll() is None and sock.exists())
        keyfile = state / (name + '.authkey')
        keyfile.write_text(enroll_key(), encoding='ascii')
        try:
            try:
                sp.run(run_cli + ['up', f'--login-server={LOGIN}', f'--auth-key=file:{keyfile}',
                                  f'--hostname={name}-lab', '--accept-dns=false', '--accept-routes=false',
                                  '--timeout=18s'], env=env, check=True, capture_output=True, timeout=23)
            except sp.CalledProcessError as exc:
                raise RuntimeError(f'{name} failed to enroll: {exc.stderr.decode(errors="replace")}') from None
        finally:
            keyfile.unlink()
        # Only local addresses are needed at enrollment. Full status also
        # queries the userspace engine while the daemon is still warming up.
        assigned = json.loads(sp.check_output(run_cli + ['status', '--json', '--peers=false'],
                                              env=env, timeout=8))['TailscaleIPs']
        ip = ipaddress.ip_address(assigned[0])
        assert ip in IP_PREFIX
        peers[name] = (ip, proxy_port, run_cli)
    assert peers['allowed'][0] != peers['denied'][0]
    return peers


def peer_status(cli, vpn, env):
    state = json.loads(sp.check_output(cli + ['status', '--json'], env=env, timeout=5))
    matches = [p for p in (state.get('Peer') or {}).values() if str(vpn) in p.get('TailscaleIPs', [])]
    assert len(matches) <= 1
    return matches[0] if matches else {}


def check_peer_readiness(peers, vpn, env, out, *, derp_only=False):
    for name, (_, _, cli) in peers.items():
        last = {}

        def ready():
            peer = peer_status(cli, vpn, env)
            # Modern peers can defer WireGuard engine registration until
            # first traffic. For relay-only, require the corrected board
            # HomeDERP to reach both peers before sending any overlay bytes.
            last.update({key: peer.get(key) for key in ('Relay', 'CurAddr', 'InEngine')})
            return peer.get('Relay') == DERP_REGION if derp_only else peer.get('InEngine')

        try:
            wait_for(name + ' netmap peer' + (' with correct home DERP' if derp_only else ''), ready, seconds=15)
        finally:
            (out / f'{name}-peer-before-traffic.json').write_text(json.dumps(last) + '\n', encoding='utf-8')


def prime_overlay(peers, vpn, env, out, *, derp_only=False):
    # An initial probe starts WireGuard handshakes before the firmware
    # listener can bind its up, link-ready tunnel interface.
    cli = peers['allowed'][2]
    with (out / 'peer-ping.log').open('xb') as f:
        for icmp in (False, True):
            opts = ['--icmp'] if icmp else (['--until-direct=false'] if derp_only else [])
            try:
                result = sp.run(cli + ['ping', '--c=2', '--timeout=3s', *opts, str(vpn)],
                                env=env, stdout=f, stderr=sp.STDOUT, check=False, timeout=10)
                rc = result.returncode
            except sp.TimeoutExpired:
                f.write(b'Tailscale LocalAPI ping timed out\n')
                rc = 124
            print(f'{"WireGuard ICMP" if icmp else "DISCO"} probe exit: {rc}', flush=True)
            if derp_only:
                assert rc == 0, 'relay probe failed; see peer-ping.log'
    if derp_only:
        assert f'via DERP({DERP_REGION})'.encode() in (out / 'peer-ping.log').read_bytes()


def verify_relay(peers, vpn, env, drops):
    counts = drops()
    assert all(c['packets'] > 0 for c in counts.values()), 'direct path was not exercised in both directions'
    observations = {}
    for name, (_, _, cli) in peers.items():
        p = peer_status(cli, vpn, env)
        assert p['Relay'] == DERP_REGION and not p.get('CurAddr') and not p.get('PeerRelay')
        assert p['RxBytes'] > 0 and p['TxBytes'] > 0
        observations[name] = {key: p.get(key) for key in ('Relay', 'CurAddr', 'PeerRelay', 'RxBytes', 'TxBytes')}
    return {'region': DERP_REGION, 'direct_udp_drop_counters': counts, 'board_peer_status': observations}


def verify_listener_snapshot(output, vpn, *, raw_open):
    assert b'(Remote target) detached]' in output, 'missing completed GDB detach'

    def ipv4(raw):
        return ipaddress.IPv4Address(struct.pack('<I', int(raw, 16)))

    interfaces = {}
    netifs = re.findall(rb'^netif ([a-z]{2})(\d+) flags=(0x[0-9a-f]+) addr=(0x[0-9a-f]+|0)\r?$', output, re.M)
    for kind, num, flags, raw_addr in netifs:
        index = int(num) + 1  # lwIP netif_get_index(netif)
        assert index not in interfaces, 'duplicate lwIP interface index'
        interfaces[index] = (f'{kind.decode()}{num.decode()}', int(flags, 16), ipv4(raw_addr))
    expected_interfaces = {}
    for kind, address in (('wg', vpn), ('st', ipaddress.IPv4Address('10.77.29.2'))):
        matches = [(name, index, ip) for index, (name, flags, ip) in interfaces.items()
                   if name.startswith(kind) and ip == address and (flags & 0x05) == 0x05]
        assert len(matches) == 1, f'expected one up {kind} interface for {address}'
        expected_interfaces[kind] = matches[0]

    expected = {23: 'wg', 80: 'wg', 2323: 'st'}
    if raw_open:
        expected[2324] = 'wg'
    result = {}
    listeners = re.findall(rb'^listen (\d+) index=(\d+) addr=(0x[0-9a-f]+|0)\r?$', output, re.M)
    assert len(listeners) == len(re.findall(rb'^listen ', output, re.M)), 'malformed listener snapshot'
    for port_raw, index_raw, ip_raw in listeners:
        port = int(port_raw)
        if port not in (23, 80, 2323, 2324):
            continue
        assert port in expected and str(port) not in result, f'unexpected or duplicate TCP/{port} listener'
        name, index, address = expected_interfaces[expected[port]]
        assert (int(index_raw), ipv4(ip_raw)) == (index, address), f'wrong local IP/interface for TCP/{port}'
        result[str(port)] = {'ifname': name, 'index': index, 'address': str(address)}
    assert set(result) == {str(port) for port in expected}, 'expected listener was absent'
    return result


def observe_listeners(args, port, env, phase='initial'):
    # Read scalars only: raw netif and pcb structs contain unrelated state.
    commands = [
        f'target remote 127.0.0.1:{port}',
        "p/x 'tail_services.c'::policy.vpn", "p/x 'tail_services.c'::policy.peer",
        "p 'tail_services.c'::worker != 0", 'set $n = netif_list',
        'while $n != 0\n printf "netif %c%c%u flags=%#x addr=%#x\\n", '
        '$n->name[0], $n->name[1], $n->num, $n->flags, $n->ip_addr.u_addr.ip4.addr\n'
        ' set $n = $n->next\nend',
        'set $t = tcp_listen_pcbs.listen_pcbs',
        'while $t != 0\n printf "listen %u index=%u addr=%#x\\n", '
        '$t->local_port, $t->netif_idx, $t->local_ip.u_addr.ip4.addr\n set $t = $t->next\nend',
        'detach',
    ]
    # -ex does not reliably interpret multiline command bodies; source the
    # fixed observation file from the private fixture state.
    probe = args.state / 'listener-probe.gdb'
    probe.write_text('\n'.join(commands) + '\n', encoding='ascii')
    log = args.out / f'listener-{phase}.log'
    with log.open('xb') as f:
        sp.run([str(args.gdb.resolve(strict=True)), '-nx', '-q', '-batch', '-iex',
                'set auto-load off', str(args.elf), '-x', str(probe)],
               env=env, stdout=f, stderr=sp.STDOUT, check=True, timeout=15)
    return log.read_bytes()


def main():
    ap = ArgumentParser(description=__doc__)
    for name in ('headscale', 'emu', 'image', 'elf', 'ca', 'server-cert', 'server-key', 'state', 'out'):
        ap.add_argument('--' + name, type=Path, required=True)
    ap.add_argument('--parent-netns', required=True, help='readlink /proc/self/ns/net before unshare')
    ap.add_argument('--tailscale', type=Path, help='opt in to data-plane tests with adjacent tailscaled binary')
    ap.add_argument('--tap', action='store_true', help='use a private tap0 instead of the user-mode NAT backend')
    ap.add_argument('--native-commands', action='store_true', help='use USB wifi/headscale commands and verify reconnects')
    ap.add_argument('--derp-only', action='store_true', help='block direct UDP within the private TAP namespace')
    ap.add_argument('--control-restart', action='store_true', help='restart the owned private Headscale/DERP process once')
    ap.add_argument('--gdb', type=Path, help='opt in to a read-only listener snapshot in the isolated TAP lab')
    ap.add_argument('--msh-captures', type=Path, help='replay verified Renode MSH bytes over virtual DX32 (requires Bumble)')
    ap.add_argument('--secure-msh', action='store_true', help='pair the virtual DX32 using the fresh USB passkey')
    ap.add_argument('--blue-pill', type=Path, help='run a live copy of the captured Blue Pill release in Renode')
    ap.add_argument('--renode', type=Path, help='Renode v1.17.1 executable for --blue-pill')
    args = ap.parse_args()
    if not __debug__:
        ap.error('enabled assertions are required')
    if args.native_commands and args.tailscale:
        ap.error('native enrollment does not configure an allowed remote peer; run this without --tailscale')
    if args.gdb and not (args.tap and args.tailscale):
        ap.error('--gdb requires the isolated TAP peer lab')
    if args.derp_only and not (args.tap and args.tailscale):
        ap.error('--derp-only requires --tap and --tailscale (plus nft in the lab namespace)')
    if args.control_restart and (not (args.tap and args.tailscale) or args.derp_only):
        ap.error('--control-restart requires the private TAP peer lab with direct UDP')
    if args.msh_captures and not (args.tap and args.tailscale):
        ap.error('--msh-captures requires the isolated TAP peer lab')
    if args.secure_msh and not args.msh_captures:
        ap.error('--secure-msh requires --msh-captures in the isolated TAP peer lab')
    if bool(args.blue_pill) != bool(args.renode) or (args.blue_pill and not args.msh_captures):
        ap.error('live Blue Pill mode requires --blue-pill, --renode and --msh-captures')
    namespace_check(args.parent_netns, tap=args.tap)
    os.umask(0o077)
    args.out.mkdir(parents=True, exist_ok=False)
    args.state.mkdir(parents=True, exist_ok=False)
    cert = args.server_cert.resolve(strict=True)
    ca = args.ca.resolve(strict=True)
    key = args.server_key.resolve(strict=True)
    host = GATEWAY if args.tap else '127.0.0.1'
    cfg = write_config(args.state.resolve(), cert, key, host)
    prefix = [str(args.headscale.resolve(strict=True)), '-c', str(cfg)]
    env = {k: v for k, v in os.environ.items()
           if not k.upper().endswith('_PROXY') and not k.startswith(('HEADSCALE_', 'TS_'))}
    env.update(TS_NO_LOGS_NO_SUPPORT='true', TS_DISABLE_CAPTIVE_PORTAL_DETECTION='true', SSL_CERT_FILE=str(ca),
               XDG_CACHE_HOME=str(args.state.resolve() / 'xdg-cache'), XDG_STATE_HOME=str(args.state.resolve() / 'xdg-state'),
               XDG_DATA_HOME=str(args.state.resolve() / 'xdg-data'))

    def invoke(*cmd):
        p = sp.run(prefix + list(cmd), stdout=sp.PIPE, stderr=sp.PIPE, check=False, env=env, timeout=18)
        if p.returncode:
            # Readable CLI diagnostics without copying successful key output.
            raise RuntimeError(f'Headscale {cmd[0]} failed: {p.stderr.decode(errors="replace")}')
        return p.stdout

    source = Path(__file__).resolve().parents[1] / 'provision-board.py'
    spec = importlib.util.spec_from_file_location('board_provision', source)
    assert spec is not None and spec.loader is not None
    board = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(board)
    counts = {}
    paths = {name: getattr(args, name) for name in ('headscale', 'emu', 'image', 'elf', 'ca', 'server_cert')}
    paths[Path(__file__).name] = Path(__file__)
    if args.tailscale:
        paths['tailscale'] = args.tailscale.resolve(strict=True)
        paths['tailscaled'] = paths['tailscale'].with_name('tailscaled')
    if args.gdb:
        paths['gdb'] = args.gdb
    serial_path = args.out / 'emulator.log'
    denied_results = {}
    sta_closed = []
    relay = None
    restart = None
    msh_result = None
    msh = importlib.import_module('dx32_msh_replay') if args.msh_captures else None
    fixture, source_elf = (), None
    if msh is not None:
        for path in (Path(__file__), source, *(Path(__file__).with_name(name) for name in
                     ('dx32_msh_replay.py', 'run_esp_emu_dx32.py', 'run_msh_source.py',
                      'run_esp_emu_lan.py', 'test_lan_wire.py')),
                     args.msh_captures / 'summary.json'):
            paths[path.name] = path
        fixture, source_elf = msh.capture_steps(args.msh_captures)
    inputs = {name: digest(path) for name, path in paths.items()}
    coverage = 'Native HTTPS enrollment; no peer data plane or physical RF'
    try:
        with ExitStack() as stack:
            if args.tap:
                observe_tap(stack, args.out / 'tap-flows.json')
            drops = stack.enter_context(relay_only(args.parent_netns)) if args.derp_only else None
            # esp-emu 1.3.0 TAP-mode DHCP gave the guest 8.8.8.8. The
            # harness only handles that address locally, with no egress.
            udp_fixture(stack, '8.8.8.8' if args.tap else host, 53, respond_dns, counts)
            udp_fixture(stack, host, 123, respond_ntp, counts)
            invoke('configtest')
            hs = stack.enter_context(owned(prefix + ['serve'], args.out / 'headscale.log', env=env))
            negotiated = wait_for('trusted Headscale HTTPS', lambda: secure_ready(hs, ca, host))
            invoke('users', 'create', 'esp32s3-lab')
            users = json.loads(invoke('users', 'list', '-o', 'json'))
            assert len(users) == 1

            def enroll_key():
                return json.loads(invoke('preauthkeys', 'create', '--user', str(users[0]['id']), '-o', 'json'))['key']

            peers = new_peers(args, stack, enroll_key, env, host) if args.tailscale else {}
            token = enroll_key()
            net = f'tap,ifname=tap0,net={SUBNET}' if args.tap else f'user,net={SUBNET},dns=127.0.0.1'
            if peers and not args.tap:
                # The guest advertises its virtual STA address. Bridge only
                # WireGuard UDP for that address inside the private namespace.
                net += ',hostfwd=udp:10.77.29.2:51820-:51820'
            argv = [str(args.emu), '--chip', 'esp32s3', '--firmware', str(args.image), '--elf', str(args.elf),
                    '--console', 'auto', '--net', net,
                    '--wifi-ssid', SSID, '--wifi-auth', 'wpa2-psk', '--wifi-password', PASSWORD]
            replay = None
            if msh is not None:
                replay = stack.enter_context(msh.replay_peer(args.out / 'ble-trace.jsonl', secure=args.secure_msh))
                argv.extend(('--ble-hci', f'tcp:127.0.0.1:{replay.port}'))
            gdb_port = None
            if args.gdb:
                with socket.socket() as reserve:
                    reserve.bind(('127.0.0.1', 0))
                    gdb_port = reserve.getsockname()[1]
                argv.extend(('--gdb', str(gdb_port)))
            serial, log = serial_path, serial_path
            if msh is not None and args.secure_msh:
                serial, log = stack.enter_context(msh.console_capture(serial_path, mask_passkey=True))
            emu = stack.enter_context(owned(argv, log, stdin=sp.PIPE, env=env))
            marker(emu, serial, b'esp-idf> ')
            if args.native_commands:
                provision_native(emu, serial, token)
            else:
                provision(emu, serial, board.wifi_frame(SSID, PASSWORD, KEY))
                print('Virtual WPA2/DHCP and USB LAN provisioning passed', flush=True)
                feed(emu, b'board tailnet\n')
                marker(emu, serial, b'TAILNET READY')
                allowed_ip = str(peers['allowed'][0]) if peers else '100.70.0.254'
                frame = board.tail_frame(LOGIN, allowed_ip, token)
                feed(emu, frame.hex().encode() + b'\n')
                output = marker(emu, serial, b'TAILNET accepted; credentials volatile')
                assert frame.hex().encode() not in output and token.encode() not in output
                print('Firmware accepted local HTTPS enrollment frame (no echo)', flush=True)
            output = marker(emu, serial, re.compile(rb'BOARD TAILNET address [\d.]+\r?\n'), timeout=60)
            matches = re.findall(rb'BOARD TAILNET address ([\d.]+)\r?\n', output)
            assert matches
            vpn = ipaddress.ip_address(matches[-1].decode())
            nodes = json.loads(invoke('nodes', 'list', '-o', 'json'))
            ours = [n for n in nodes if n['name'] == 'esp32s3-shell']
            assert len(nodes) == len(peers) + 1 and len(ours) == 1
            assert vpn in IP_PREFIX and str(vpn) in ours[0]['ip_addresses']
            assert counts[53] and counts[123]
            print(f'Native HTTPS Headscale enrollment PASS: {vpn}', flush=True)
            if args.native_commands:
                check_native_lifecycle(emu, serial, vpn)
                again = json.loads(invoke('nodes', 'list', '-o', 'json'))
                assert len(again) == 1 and again[0]['id'] == ours[0]['id']
                transcript = serial.read_bytes()
                assert token.encode() not in transcript and PASSWORD.encode() not in transcript
                assert b'Tailnet Telnet/HTTP listeners ready' not in transcript
                coverage = 'Native USB Wi-Fi/Headscale lifecycle and isolated enrollment; no remote listener or physical RF'
                print('USB Wi-Fi/Headscale lifecycle PASS: hidden input, manual disconnect, repeated reconnect, same node', flush=True)
            if peers:
                check_native_peers(emu, serial, peers)
                # Route-selection experiments need the reference client's
                # engine metadata. The ordinary peer test gates on actual
                # socket replies, not the optional status snapshot.
                if args.derp_only or args.control_restart:
                    check_peer_readiness(peers, vpn, env, args.out, derp_only=args.derp_only)
                prime_overlay(peers, vpn, env, args.out, derp_only=args.derp_only)
                marker(emu, serial, b'Tailnet Telnet/HTTP listeners ready', timeout=12)
                if gdb_port is not None:
                    verify_listener_snapshot(observe_listeners(args, gdb_port, env), vpn, raw_open=False)
                denied_results = check_overlay(peers['allowed'][1], peers['denied'][1], vpn)
                coverage = 'Native HTTPS enrollment and WireGuard Telnet/HTTP; no physical RF or TCP/2324 bridge'
                if args.tap:
                    check_sta_isolation()
                    sta_closed = [23, 80, 2324]
                if args.control_restart:
                    restart = check_control_restart(args.out, stack, emu, serial, hs, prefix, ca, env, peers, vpn, invoke)
                if msh is not None and replay is not None:
                    def observe(phase):
                        assert gdb_port is not None
                        return observe_listeners(args, gdb_port, env, phase)

                    snapshot = observe if gdb_port is not None else None
                    if args.blue_pill:
                        from renode_msh_live import live_uart
                        with live_uart(args.blue_pill, args.renode, args.out / 'renode', source_elf) as uart:
                            msh_result = check_msh(emu, serial, board, replay, fixture, peers, vpn,
                                                   uart=uart, observe=snapshot)
                    else:
                        msh_result = check_msh(emu, serial, board, replay, fixture, peers, vpn, observe=snapshot)
                    msh_result['blue_pill_elf_sha256'] = source_elf
                    check_overlay(peers['allowed'][1], peers['denied'][1], vpn)
                    assert (fixture, source_elf) == msh.capture_steps(args.msh_captures)
                    coverage = ('WireGuard Telnet/HTTP and TCP/2324↔NimBLE↔virtual DX32↔live Renode USART1; no physical RF'
                                if args.blue_pill else 'WireGuard Telnet/HTTP and TCP/2324↔NimBLE↔GATT capture replay; no physical RF')
                if drops is not None:
                    relay = verify_relay(peers, vpn, env, drops)
                check_tailnet_admin(peers['allowed'][1], vpn)
                coverage += '; admitted Tailnet admin commands exercised'
            assert emu.poll() is None and not FATAL.search(serial.read_bytes())
            assert inputs == {name: digest(path) for name, path in paths.items()}
        if msh_result:
            msh_result['ble_trace_sha256'] = digest(args.out / 'ble-trace.jsonl')
            if args.blue_pill:
                msh_result['renode_summary_sha256'] = digest(args.out / 'renode' / 'summary.json')
        (args.out / 'summary.json').write_text(json.dumps({
            'result': 'PASS', 'controller_tls': negotiated, 'firmware_tailnet_ipv4': str(vpn),
            'underlay': 'tap' if args.tap else 'user',
            'derp_only': relay,
            'control_restart': restart,
            'input_sha256': inputs, 'udp_responses': counts, 'denied_peer_results': denied_results,
            'sta_tcp_refused_unarmed': sta_closed,
            'dx32_msh_replay': msh_result,
            'coverage': coverage,
            'emulator_log_sha256': digest(serial_path),
        }, indent=2) + '\n', encoding='utf-8')
        if msh_result:
            print(f'TCP/2324 ↔ real guest NimBLE ↔ virtual DX32 ↔ {msh_result["uart_source"]} PASS', flush=True)

    finally:
        print(f'Isolated DNS/NTP socket responses: {counts}', flush=True)


if __name__ == '__main__':
    main()
