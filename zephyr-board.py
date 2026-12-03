"""Windows Zephyr board client. No secrets accepted as arguments or emitted to logs."""
import argparse
import codecs
from contextlib import ExitStack
import ctypes
from ctypes import wintypes
import importlib.util
from ipaddress import IPv4Address, IPv4Interface
import json
import os
from pathlib import Path
import re
import socket
import ssl
import struct
import sys
import time

ROOT = Path(__file__).resolve().parent
PRIVATE = ROOT / 'shell-private'
DEFAULT_PORT = 2323

# Share the protocol and relay without adding a file to the Termux bundle.
_wifi_spec = importlib.util.spec_from_file_location('zephyr_wifi', ROOT / 'termux-client' / 'zephyr_wifi.py')
wifi = importlib.util.module_from_spec(_wifi_spec)
_wifi_spec.loader.exec_module(wifi)
PROMPT = wifi.PROMPT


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


def _read_prompt(conn, expected_prompt=None):
    received = bytearray()
    while not (prompt := wifi.match_prompt(received, expected_prompt)):
        data = conn.recv(8192)
        if not data:
            raise ConnectionError('Board closed the TLS session.')
        received.extend(data)
        if len(received) > 32768:
            raise ValueError('Board response exceeds the client limit.')
    output = received[:-len(prompt)].decode('utf-8', errors='replace')
    return output, prompt


def read_prompt(conn, *, expected_prompt=None):
    return _read_prompt(conn, expected_prompt)[0]


def connect_board(host, local_interface=None, *, port=DEFAULT_PORT):
    if local_interface is None:
        return socket.create_connection((host, port), timeout=7)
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
        conn.connect((str(board), port))
        return conn
    except BaseException:
        conn.close()
        raise


class WindowsTerminal:
    def __init__(self):
        import msvcrt

        self._kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        self._get_mode = self._kernel.GetConsoleMode
        self._get_mode.argtypes = (wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD))
        self._get_mode.restype = wintypes.BOOL
        self._input = msvcrt.get_osfhandle(sys.stdin.fileno())
        self._output = msvcrt.get_osfhandle(sys.stdout.fileno())
        self._kbhit = msvcrt.kbhit

    def modes(self):
        input_mode, output_mode = wintypes.DWORD(), wintypes.DWORD()
        if (self._get_mode(self._input, ctypes.byref(input_mode))
                and self._get_mode(self._output, ctypes.byref(output_mode))):
            return input_mode.value, output_mode.value
        return None

    def run(self, tls, initial):
        set_mode = self._kernel.SetConsoleMode
        set_mode.argtypes = (wintypes.HANDLE, wintypes.DWORD)
        set_mode.restype = wintypes.BOOL
        io_args = (wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
                   ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p)
        read, write = self._kernel.ReadConsoleW, self._kernel.WriteFile
        read.argtypes = write.argtypes = io_args
        read.restype = write.restype = wintypes.BOOL
        input_mode, output_mode = self.modes()
        keys = codecs.getincrementaldecoder('utf-16-le')('replace')
        # Retain only an incomplete UTF-8 unit between writes; surrogateescape
        # makes the byte path reversible even for invalid sequences. Windows,
        # not the client, decides how its UTF-8 console displays such bytes.
        screen = codecs.getincrementaldecoder('utf-8')('surrogateescape')
        get_cp, set_cp = self._kernel.GetConsoleOutputCP, self._kernel.SetConsoleOutputCP
        get_cp.argtypes, get_cp.restype = (), wintypes.UINT
        set_cp.argtypes, set_cp.restype = (wintypes.UINT,), wintypes.BOOL
        original_cp = get_cp()
        count = wintypes.DWORD()
        unit = ctypes.create_string_buffer(2)

        def checked(call, *args):
            if not call(*args):
                raise ctypes.WinError(ctypes.get_last_error())

        def poll_input():
            data = bytearray()
            # Bound the batch so pasted input cannot starve output or EOF.
            for _ in range(256):
                if not self._kbhit():
                    break
                checked(read, self._input, unit, 1, ctypes.byref(count), None)
                data.extend(unit.raw[:2 * count.value])
                if unit.raw == b'\x1d\0':
                    break
            return keys.decode(data).encode('utf-8')

        def write_output(data, *, final=False):
            encoded = screen.decode(data, final=final).encode('utf-8', 'surrogateescape')
            while encoded:
                checked(write, self._output, encoded, len(encoded), ctypes.byref(count), None)
                if not count.value:
                    raise OSError('Windows console accepted no output bytes')
                encoded = encoded[count.value:]

        print('[TLS PSK terminal; Ctrl+] exits]', file=sys.stderr, flush=True)
        with ExitStack() as restore:
            # VT input without PROCESSED_INPUT, LINE_INPUT or ECHO_INPUT.
            checked(set_mode, self._input, (input_mode & ~0x0007) | 0x0200)
            restore.callback(checked, set_mode, self._input, input_mode)
            # As in the USB client: PROCESSED_OUTPUT | VIRTUAL_TERMINAL_PROCESSING.
            checked(set_mode, self._output, output_mode | 0x0001 | 0x0004)
            restore.callback(checked, set_mode, self._output, output_mode)
            if original_cp != 65001:
                checked(set_cp, 65001)
                restore.callback(checked, set_cp, original_cp)
            restore.callback(write_output, b'', final=True)
            wifi.relay_terminal(tls, initial, write_output, poll_input=poll_input)


def prompt_credentials():
    # CPython's Windows getpass reads CONIN$ directly, even when --command-json-
    # stdin uses a pipe. Fail before prompting if no console is attached.
    try:
        console_input = os.open('CONIN$', os.O_RDONLY)
    except OSError as exc:
        raise ValueError('--prompt-psk requires an attached Windows console.') from exc
    os.close(console_input)
    return wifi.decode_psk(wifi.secret('Endpoint-specific TLS PSK (hex): '))


def lan(host, commands, wrong_key=False, local_interface=None, *, port=DEFAULT_PORT,
        mode='zephyr', prompt_psk=False, psk_identity=None):
    if not getattr(ssl, 'HAS_PSK', False):
        raise RuntimeError('This command requires Python >= 3.13 with OpenSSL PSK support.')
    raw = mode == 'raw'
    console = None
    if commands is None and sys.platform == 'win32' and sys.stdin.isatty() and sys.stdout.isatty():
        candidate = WindowsTerminal()
        if candidate.modes() is not None:
            console = candidate
    if raw and console is None:
        raise ValueError('Raw TLS mode requires interactive console input and output; omit --command.')
    if prompt_psk:
        if not host:
            raise ValueError('--prompt-psk requires an explicit --host.')
        key = prompt_credentials()
        identity = psk_identity or wifi.IDENTITY
    else:
        if port != DEFAULT_PORT:
            raise ValueError('Stored credentials are restricted to TCP port 2323; use --prompt-psk for a different endpoint.')
        last_ip = (PRIVATE / 'last-ip.txt').read_text(encoding='ascii').strip()
        if host and host != last_ip:
            raise ValueError('Stored credentials are restricted to the provisioned IP; use --prompt-psk for a different endpoint.')
        host = str(IPv4Address(last_ip))
        c = read_credentials()
        key = bytes.fromhex(c['psk'])
        identity = c['identity']
    if wrong_key:
        key = bytes([key[0] ^ 1]) + key[1:]
    ctx = wifi.tls_context(key, identity)
    with connect_board(host, local_interface, port=port) as tcp, ctx.wrap_socket(tcp) as conn:
        if raw:
            console.run(conn, b'')
            return
        _, prompt = _read_prompt(conn)
        if wrong_key:
            raise RuntimeError('Server unexpectedly accepted an incorrect key.')
        if commands is not None:
            for command in commands:
                run(conn, command, expected_prompt=prompt)
            return
        if console is not None and mode == 'zephyr':
            initial = wifi.negotiate_terminal(conn)
            if initial is None:
                raise ValueError(wifi.LEGACY_NOTICE + ' In PowerShell use -LanMode legacy or -Command.')
            console.run(conn, initial)
            return
        print(f'{conn.version()} / {conn.cipher()[0]} — :quit to exit')
        while True:
            try:
                command = input(prompt.decode('ascii'))
            except (KeyboardInterrupt, EOFError):
                break
            if command == ':quit':
                break
            run(conn, command, expected_prompt=prompt)


def run(conn, command, *, expected_prompt=PROMPT):
    data = command.encode('utf-8')
    if len(data) > 191 or any(c < 32 or c == 127 for c in data):
        raise ValueError('One command per line, no control bytes, maximum 191 UTF-8 bytes.')
    conn.sendall(data + b'\n')
    print(read_prompt(conn, expected_prompt=expected_prompt), end='', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest='mode', required=True)
    modes.add_parser('provision').add_argument('--port', default='COM3')
    lan_args = modes.add_parser('lan')
    lan_args.add_argument('--host')
    lan_args.add_argument('--port', type=int, default=DEFAULT_PORT)
    lan_args.add_argument('--mode', choices=('zephyr', 'legacy', 'raw'), default='zephyr',
                          help='legacy: line client; raw: TLS terminal from byte zero without Zephyr negotiation')
    lan_args.add_argument('--prompt-psk', action='store_true', help='prompt for a separate PSK for an explicit endpoint')
    lan_args.add_argument('--psk-identity', type=wifi.parse_identity, help='public identity for --prompt-psk')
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
    if not 1 <= a.port <= 65535:
        parser.error('port must be 1-65535')
    if a.psk_identity is not None and not a.prompt_psk:
        parser.error('--psk-identity requires --prompt-psk')
    if a.expect_wrong_key_rejected and (a.mode == 'raw' or a.prompt_psk):
        parser.error('wrong-key test requires the stored Zephyr endpoint credentials')
    options = dict(local_interface=a.local_interface, port=a.port, mode=a.mode,
                   prompt_psk=a.prompt_psk, psk_identity=a.psk_identity)
    if not a.expect_wrong_key_rejected:
        try:
            lan(a.host, a.command, **options)
        except (OSError, ValueError, RuntimeError) as exc:
            parser.exit(1, f'zephyr-shell: {exc}\n')
        return
    lan(a.host, [], **options)
    try:
        lan(a.host, [], wrong_key=True, **options)
    except ssl.SSLError as e:
        if e.reason not in ('UNEXPECTED_EOF_WHILE_READING', 'DECRYPTION_FAILED_OR_BAD_RECORD_MAC',
                            'SSLV3_ALERT_BAD_RECORD_MAC', 'TLSV1_ALERT_DECRYPT_ERROR'):
            raise
        lan(a.host, [], **options)
        print(f'PASS: incorrect key rejected; the correct key worked before and after ({e.reason}).')


if __name__ == '__main__':
    main()
