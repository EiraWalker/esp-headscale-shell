# SPDX-License-Identifier: Apache-2.0
"""Probe a disposable, test-key LAN shell; never provision or use a real key.

Provision the public fixture key bytes(range(32)) on an isolated candidate,
then run with its explicit --host and --port. Requires Python 3.13+ and PSK.
"""

import argparse
import socket
import ssl
import time

KEY = bytes(range(32))
IDENTITY = 'zephyr-shell'
CIPHER = 'PSK-AES128-GCM-SHA256'
PROMPT = b'esp-idf> '
ACK = b'ZEPHYR TERMINAL 1\r\n'


def connect(endpoint, *, key=KEY, identity=IDENTITY, cipher=CIPHER,
            version=ssl.TLSVersion.TLSv1_2):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ctx.maximum_version = version
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.set_ciphers(cipher)
    ctx.set_psk_client_callback(lambda _hint: (identity, key))
    with socket.create_connection(endpoint, timeout=7) as raw:
        return ctx.wrap_socket(raw)


def read_expected(peer, expected):
    data = bytearray()
    while len(data) < len(expected):
        if not (part := peer.recv(len(expected) - len(data))):
            break
        data.extend(part)
    assert data == expected, f'expected {expected!r}; got {bytes(data)!r}'


def probe(endpoint):
    for label, key, identity, cipher in (
        ('key', b'\xff' * 32, IDENTITY, CIPHER),
        ('identity', KEY, 'not-zephyr-shell', CIPHER),
        ('cipher', KEY, IDENTITY, 'PSK-AES256-GCM-SHA384'),
    ):
        try:
            with connect(endpoint, key=key, identity=identity, cipher=cipher):
                raise AssertionError(f'Unexpectedly authenticated with {label} override')
        except (ssl.SSLError, ConnectionResetError):
            pass
    try:
        with connect(endpoint, version=ssl.TLSVersion.TLSv1_3):
            raise AssertionError('Unexpectedly negotiated TLS 1.3')
    except (ssl.SSLError, ConnectionResetError):
        pass
    with socket.create_connection(endpoint, timeout=7) as plain:
        plain.sendall(b'board ping plain\n')
        try:
            result = plain.recv(512)
            assert not result or result[:2] == b'\x15\x03', f'Plaintext response: {result!r}'
        except ConnectionResetError:
            pass

    # One silent unauthenticated peer cannot hold the one-client worker indefinitely.
    with socket.create_connection(endpoint, timeout=7) as silent:
        started = time.monotonic()
        try:
            assert silent.recv(1) == b'', 'Unexpected pre-handshake output'
        except ConnectionResetError:
            pass
        elapsed = time.monotonic() - started
        assert elapsed < 6.5, f'Handshake deadline not enforced: {elapsed:.3f}s'

    with connect(endpoint) as peer:
        negotiated = peer.cipher()
        assert negotiated and negotiated[:2] == (CIPHER, 'TLSv1.2')
        read_expected(peer, PROMPT)
        peer.sendall(b':terminal-v1\r\nboard provision\nboard ping legacy\r\n')
        unavailable = b'Command not available over TLS; type help\r\n' + PROMPT
        read_expected(peer, unavailable * 2 + b'PONG legacy\r\n' + PROMPT)
        peer.sendall(b':terminal-')
        peer.sendall(b'v1\nboard ping prefetched\n')
        read_expected(peer, ACK + b'\r\n' + PROMPT + b'board ping prefetched\r\n'
                      b'PONG prefetched\r\n' + PROMPT)
        peer.sendall(b'board pi')
        read_expected(peer, b'board pi')
        time.sleep(0.2)  # Pausing mid-command must not close or clear the editor.
        peer.sendall(b'ng resumed\n')
        read_expected(peer, b'ng resumed\r\nPONG resumed\r\n' + PROMPT)
        peer.sendall(b'resize\n')
        read_expected(peer, b'resize\r\n\x1b7\x1b[250B\x1b[250C\x1b[6n\x1b8' + PROMPT)
        peer.sendall(b'\x1b[24;')
        peer.sendall(b'32Rboard ping sized-token\n')
        read_expected(peer, b'board ping sized-token\r\nPONG sized-token\r\n' + PROMPT)
        peer.sendall(b'board echo width-control-1234\n')
        read_expected(peer, b'board echo width-contro\r\nl-1234\r\nECHO width-control-1234\r\n' + PROMPT)

    with connect(endpoint) as peer:
        read_expected(peer, PROMPT)
        peer.sendall(b'board ping reconnect\n')
        read_expected(peer, b'PONG reconnect\r\n' + PROMPT)
    print('LAN TLS wire PASS: exact suite/identity, rejects invalid auth/plaintext, '
          'handshake deadline, legacy and terminal replies, VT100 resize, reconnect')


def main():
    if not __debug__ or not getattr(ssl, 'HAS_PSK', False):
        raise SystemExit('Python TLS-PSK and enabled assertions are required')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--host', required=True)
    parser.add_argument('--port', type=int, default=2323)
    args = parser.parse_args()
    probe((args.host, args.port))


if __name__ == '__main__':
    main()
