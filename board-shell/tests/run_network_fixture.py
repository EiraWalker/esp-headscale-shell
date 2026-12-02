# SPDX-License-Identifier: Apache-2.0
"""Exercise the Zephyr Ethernet guest on loopback-forwarded TLS-PSK ports (Python 3.13+)."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import http.client
import io
import json
import socket
import ssl
import time
from typing import cast

HOST = '127.0.0.1'
PSK = bytes(range(32))
IDENTITY = 'zephyr-shell'
CIPHERSUITE = 'PSK-AES128-GCM-SHA256'
GET_HEALTH = b'GET /healthz HTTP/1.1\r\nHost: fixture\r\n\r\n'


def connect(port, key=PSK, identity=IDENTITY, *, timeout=5):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_2
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.set_ciphers(CIPHERSUITE)
    context.set_psk_client_callback(lambda _hint: (identity, key))
    with socket.create_connection((HOST, port), timeout=timeout) as raw:
        peer = context.wrap_socket(raw)
    cipher = peer.cipher()
    if cipher is None or cipher[:2] != (CIPHERSUITE, 'TLSv1.2'):
        peer.close()
        raise AssertionError('Guest negotiated an unexpected TLS cipher or version')
    return peer


def read_until(peer, marker):
    data = bytearray()
    while marker not in data and len(data) < 8192:
        chunk = peer.recv(1024)
        if not chunk:
            break
        data.extend(chunk)
    if marker not in data:
        raise AssertionError(f'Missing {marker!r} in guest output {data!r}')
    return bytes(data)


def shell_ping(port):
    with connect(port) as peer:
        read_until(peer, b'zephyr> ')
        peer.sendall(b':terminal-v1\n')
        assert read_until(peer, b'zephyr> ').startswith(b'ZEPHYR TERMINAL 1\r\n')
        peer.sendall(b'board ping ethernet-qemu\n')
        read_until(peer, b'\r\nPONG ethernet-qemu\r\n')
        # Do not send a TLS close_notify while the editor thread might still write.
        # The subsequent reconnect checks that transport EOF frees the session.


def response(peer, chunks):
    for chunk in chunks:
        peer.sendall(chunk)
    payload = bytearray()
    while data := peer.recv(1024):
        payload.extend(data)
        assert len(payload) <= 8192, 'Guest returned an oversized response'
    # Use the HTTP parser on the wire bytes, then check the actual EOF and length.
    class Wire:
        def makefile(self, _mode):
            return io.BytesIO(payload)

    parsed = http.client.HTTPResponse(cast(socket.socket, Wire()))
    parsed.begin()
    body = parsed.read()
    assert len(body) == int(parsed.headers['Content-Length'])
    assert payload.partition(b'\r\n\r\n')[2] == body, 'Unexpected bytes after response body'
    assert parsed.headers['Connection'].lower() == 'close'
    return parsed.status, parsed.headers, body


def request(port, *chunks):
    with connect(port) as peer:
        return response(peer, chunks)


def health(port):
    status, headers, body = request(port, GET_HEALTH[:11], GET_HEALTH[11:-1], GET_HEALTH[-1:])
    assert status == 200 and headers.get_content_type() == 'application/json'
    assert json.loads(body)['status'] == 'ok'


def smoke(shell_port, http_port):
    shell_ping(shell_port)
    print('QEMU Ethernet: native TLS shell PONG', flush=True)
    health(http_port)
    print('QEMU Ethernet: fragmented HTTP healthz via TLS-PSK', flush=True)


def full_suite(shell_port, http_port):
    status, headers, body = request(http_port, b'GET / HTTP/1.1\r\nHost: other.invalid\r\n\r\n')
    assert status == 200 and headers.get_content_type() == 'text/html' and b'Zephyr' in body
    assert b'other.invalid' not in body
    for path in (b'/missing', b'/healthz/extra', b'/healthz?other=1'):
        assert request(http_port, b'GET ' + path + b' HTTP/1.1\r\nHost: fixture\r\n\r\n')[0] == 404
    status, headers, _ = request(http_port, b'POST /healthz HTTP/1.1\r\nHost: fixture\r\n\r\n')
    assert status == 405 and headers['Allow'] == 'GET'
    assert request(http_port, b'GET /healthz HTTP/1.1\r\nBad Header\r\n\r\n')[0] == 400
    for host in (b'', b'Host:\r\n', b'Host: user@fixture\r\n',
                 b'Host: fixture\r\nHOST: other\r\n'):
        assert request(http_port, b'GET /healthz HTTP/1.1\r\n' + host + b'\r\n')[0] == 400
    assert request(http_port, b'GET /healthz HTTP/1.1\r\nHost: fixture\r\n'
                   b'Transfer-Encoding: chunked\r\n\r\n')[0] == 400
    assert request(http_port, b'GET /healthz HTTP/1.1\r\nHost: fixture\r\n'
                   b'tRaNsFeR-eNcOdInG: identity\r\n\r\n')[0] == 400
    assert request(http_port, b'GET /healthz HTTP/1.1\r\nHost: fixture\r\n'
                   b'Content-Length: 1\r\n\r\n')[0] == 400
    assert request(http_port, b'GET / HTTP/1.1\r\nHost: fixture\r\nX-Fill: ' + b'a' * 1000,
                   b'b' * 1100)[0] == 431
    prefix = GET_HEALTH[:-2] + b'X-Fill: '
    boundary = prefix + b'a' * (2048 - len(prefix) - 4) + b'\r\n\r\n'
    assert request(http_port, boundary[:1000], boundary[1000:])[0] == 200
    assert request(http_port, boundary)[0] == 200
    assert request(http_port, GET_HEALTH + GET_HEALTH)[0] == 200  # Exactly one reply and EOF.
    print('QEMU Ethernet: root, exact routes, method, malformed/body/size rejection, no pipelining')

    for port in (shell_port, http_port):
        for key, identity in ((b'\xff' * 32, IDENTITY), (PSK, 'not-zephyr-shell')):
            try:
                with connect(port, key, identity):
                    raise AssertionError(f'Bad TLS-PSK credential accepted on {port}')
            except (ssl.SSLError, ConnectionResetError):
                pass
        with socket.create_connection((HOST, port), timeout=5) as raw:
            raw.sendall(GET_HEALTH)
            try:
                wire = raw.recv(1024)
                assert not wire or wire.startswith(b'\x15\x03'), 'Plaintext on secure port'
            except ConnectionResetError:
                pass
    print('QEMU Ethernet: both listeners reject wrong key, wrong identity, and plaintext')

    with connect(http_port, timeout=7) as slow:
        start = time.monotonic()
        slow.sendall(b'GET /healthz HTTP/1.1\r\nHost: fixture\r\nX-Partial: ')
        with connect(shell_port) as shell:
            read_until(shell, b'zephyr> ')
            shell.sendall(b'board ping while-http-stalled\n')
            read_until(shell, b'PONG while-http-stalled\r\n')
            # Keep a live shell open while a fresh HTTP session succeeds.
            while time.monotonic() - start < 4:
                time.sleep(0.5)
                try:
                    slow.sendall(b'x')
                except (ssl.SSLEOFError, ConnectionResetError, BrokenPipeError):
                    break
            try:
                assert slow.recv(1024) == b'', 'Partial headers received an HTTP response'
            except (ConnectionResetError, BrokenPipeError):
                pass  # QEMU may reset when the in-flight dripped byte reaches a closed socket.
            assert time.monotonic() - start < 6, 'Slow headers held the worker past the deadline'
            health(http_port)
    shell_ping(shell_port)
    with ThreadPoolExecutor(1) as worker:
        burst = worker.submit(lambda: [health(http_port) for _ in range(24)])
        for _ in range(4):
            time.sleep(0.6)
            assert not burst.done(), 'The HTTP burst ended before the overlap probe'
            shell_ping(shell_port)
        burst.result(timeout=12)
    print('QEMU NETWORK FIXTURE PASS: header deadline, socket reuse, 24 health checks with '
          '4 fresh native shell sessions during the burst')


def main():
    if not __debug__:
        raise SystemExit('Run this fixture without Python assertions disabled')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--shell-port', type=int, default=12323)
    parser.add_argument('--http-port', type=int, default=18443)
    parser.add_argument('--smoke', action='store_true')
    args = parser.parse_args()
    if not getattr(ssl, 'HAS_PSK', False):
        raise SystemExit('This fixture requires Python with OpenSSL TLS-PSK support')
    smoke(args.shell_port, args.http_port)
    if not args.smoke:
        full_suite(args.shell_port, args.http_port)


if __name__ == '__main__':
    main()
