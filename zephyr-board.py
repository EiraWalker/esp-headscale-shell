"""Windows Zephyr board client. No secrets accepted as arguments or emitted to logs."""
import argparse
import ctypes
from ctypes import wintypes
from ipaddress import IPv4Address, IPv4Interface
import json
from pathlib import Path
import re
import socket
import ssl
import struct
import sys
import time

ROOT = Path(__file__).resolve().parent
PRIVATE = ROOT / 'shell-private'
PROMPT = b'zephyr> '


def read_credentials():
    class Blob(ctypes.Structure):
        _fields_ = [('size', wintypes.DWORD), ('data', ctypes.POINTER(ctypes.c_ubyte))]

    data = (PRIVATE / 'lan-credentials.dpapi').read_bytes()
    buffer = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
    source, plain = Blob(len(data), buffer), Blob()
    crypt = ctypes.WinDLL('crypt32', use_last_error=True)
    free = ctypes.WinDLL('kernel32', use_last_error=True).LocalFree
    free.argtypes = [ctypes.c_void_p]
    free.restype = ctypes.c_void_p
    if not crypt.CryptUnprotectData(ctypes.byref(source), None, None, None, None, 1, ctypes.byref(plain)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return json.loads(ctypes.string_at(plain.data, plain.size))
    finally:
        ctypes.memset(plain.data, 0, plain.size)
        free(plain.data)


def open_serial(port):
    import serial

    conn = serial.Serial(port=None, baudrate=115200, timeout=.2, write_timeout=3)
    conn.dtr = conn.rts = False
    conn.port = port
    conn.open()
    return conn


def await_serial(conn, pattern, timeout, pending=None):
    seen = pending if pending is not None else bytearray()
    stop = time.monotonic() + timeout
    while time.monotonic() < stop:
        if match := re.search(pattern, seen):
            # Take a match over immutable bytes before removing the consumed prefix.
            result = re.search(pattern, bytes(seen[:match.end()]))
            del seen[:match.end()]
            return result
        if len(seen) > 4096:
            del seen[:-2048]
        seen.extend(conn.read(1024))
    raise TimeoutError('No matching board reply; inspect with USB shell.')


def provision(port):
    c = read_credentials()
    ssid = c['ssid'].encode('utf-8')
    password = c['password'].encode('utf-8')
    psk = bytes.fromhex(c['psk'])
    pending = bytearray()
    with open_serial(port) as conn:
        conn.reset_input_buffer()
        conn.write(b'\x03\rboard provision\r')
        await_serial(conn, rb'PROVISION READY', 4, pending)
        frame = bytes([len(ssid), len(password)]) + ssid + password + psk
        conn.write(frame.hex().encode('ascii') + b'\r')
        await_serial(conn, rb'PROVISION accepted', 5, pending)
        print('Device accepted volatile credentials via USB.', flush=True)
        m = await_serial(conn, rb'BOARD TLS ready (\d+\.\d+\.\d+\.\d+):2323', 55, pending)
        host = m[1].decode('ascii')
    (PRIVATE / 'last-ip.txt').write_text(host + '\n', encoding='ascii')
    print(f'Zephyr LAN: {host}:2323')


def read_prompt(conn):
    received = bytearray()
    while received != PROMPT and not received.endswith(b'\n' + PROMPT):
        data = conn.recv(8192)
        if not data:
            raise ConnectionError('Board closed the TLS session.')
        received.extend(data)
        if len(received) > 32768:
            raise ValueError('Board response exceeds the client limit.')
    return bytes(received[:-len(PROMPT)]).decode('utf-8', errors='replace')


def connect_board(host, local_interface=None):
    if local_interface is None:
        return socket.create_connection((host, 2323), timeout=7)
    index, source = local_interface
    index = int(index)
    interface = IPv4Interface(source)
    board = IPv4Address(host)
    if (sys.platform != 'win32' or not 1 <= index <= 0xffffffff or board == interface.ip
            or board not in interface.network or board.is_multicast or board.is_unspecified
            or (interface.network.prefixlen < 31
                and board in (interface.network.network_address, interface.network.broadcast_address))):
        raise ValueError('Interface selection requires a different unicast IPv4 on the same local subnet.')
    conn = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        conn.settimeout(7)
        conn.setsockopt(socket.IPPROTO_IP, getattr(socket, 'IP_UNICAST_IF', 31), struct.pack('!I', index))
        conn.bind((str(interface.ip), 0))
        conn.connect((str(board), 2323))
        return conn
    except BaseException:
        conn.close()
        raise


def lan(host, commands, wrong_key=False, local_interface=None):
    if not ssl.HAS_PSK:
        raise RuntimeError('This command requires Python >= 3.13 with OpenSSL PSK support.')
    if not host:
        host = (PRIVATE / 'last-ip.txt').read_text(encoding='ascii').strip()
    c = read_credentials()
    key = bytes.fromhex(c.pop('psk'))
    identity = c.pop('identity')
    del c
    if wrong_key:
        key = bytes([key[0] ^ 1]) + key[1:]
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # Authentication is the mutually held random PSK, not a certificate.
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_ciphers('PSK-AES128-GCM-SHA256')
    ctx.set_psk_client_callback(lambda _hint: (identity, key))
    with connect_board(host, local_interface) as tcp, ctx.wrap_socket(tcp) as conn:
        read_prompt(conn)
        if wrong_key:
            raise RuntimeError('Server unexpectedly accepted an incorrect key.')
        if commands is not None:
            for command in commands:
                run(conn, command)
            return
        print(f'{conn.version()} / {conn.cipher()[0]} — :quit to exit')
        while True:
            try:
                command = input('zephyr> ')
            except (KeyboardInterrupt, EOFError):
                break
            if command == ':quit':
                break
            run(conn, command)


def run(conn, command):
    data = command.encode('utf-8')
    if len(data) > 191 or any(c < 32 or c == 127 for c in data):
        raise ValueError('One command per line, no control bytes, maximum 191 UTF-8 bytes.')
    conn.sendall(data + b'\n')
    print(read_prompt(conn), end='', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest='mode', required=True)
    modes.add_parser('provision').add_argument('--port', default='COM3')
    lan_args = modes.add_parser('lan')
    lan_args.add_argument('--host')
    lan_args.add_argument('--local-interface', nargs=2, metavar=('INDEX', 'SOURCE/PREFIX'))
    lan_args.add_argument('-c', '--command', action='append')
    lan_args.add_argument('--command-json-stdin', action='store_true')
    lan_args.add_argument('--expect-wrong-key-rejected', action='store_true')
    a = parser.parse_args()
    if a.mode == 'provision':
        provision(a.port)
        return
    if a.command_json_stdin:
        if a.command is not None or a.expect_wrong_key_rejected:
            parser.error('--command-json-stdin cannot be combined with other command or test options')
        a.command = json.load(sys.stdin)
        if not isinstance(a.command, list) or not all(isinstance(c, str) for c in a.command):
            parser.error('stdin must contain a JSON array of command strings')
    if not a.expect_wrong_key_rejected:
        lan(a.host, a.command, local_interface=a.local_interface)
        return
    lan(a.host, [], local_interface=a.local_interface)
    try:
        lan(a.host, [], wrong_key=True, local_interface=a.local_interface)
    except ssl.SSLError as e:
        if e.reason not in ('UNEXPECTED_EOF_WHILE_READING', 'DECRYPTION_FAILED_OR_BAD_RECORD_MAC',
                            'SSLV3_ALERT_BAD_RECORD_MAC', 'TLSV1_ALERT_DECRYPT_ERROR'):
            raise
        lan(a.host, [], local_interface=a.local_interface)
        print(f'PASS: incorrect key rejected; the correct key worked before and after ({e.reason}).')


if __name__ == '__main__':
    main()
