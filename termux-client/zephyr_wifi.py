"""Zephyr shell and native terminal over TLS 1.2 with an external PSK."""

import argparse
import getpass
import hashlib
import importlib.util
from ipaddress import IPv4Address, IPv4Interface
import os
import pathlib
import re
import select
import socket
import ssl
import stat
import sys
import warnings

IDENTITY = "zephyr-shell"  # Public TLS key selector, not a username/password.
CIPHER = "PSK-AES128-GCM-SHA256"
PROMPT = b"zephyr> "
PROMPTS = (PROMPT, b"esp-idf> ")
DEFAULT_PORT = 2323
TERMINAL_ACK = b"ZEPHYR TERMINAL 1\r\n"
LEGACY_REPLIES = tuple(b"Command not available over TLS; type help\r\n" + prompt for prompt in PROMPTS)
LEGACY_REPLY = LEGACY_REPLIES[0]
LEGACY_NOTICE = "Board firmware does not support the native TLS terminal; update it, or use --mode legacy / --command for line mode."
KEY_FILE_MAGIC = b"zephyr-psk-aesgcm-v1\0"
PBKDF2_ITERATIONS = 600_000
SALT_LENGTH = 16
NONCE_LENGTH = 12
TAG_LENGTH = 16
HEADER_LENGTH = len(KEY_FILE_MAGIC) + SALT_LENGTH + NONCE_LENGTH


def secret(prompt):
    # Refuse getpass's echo-on fallback, rather than leak a secret to the terminal.
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            return getpass.getpass(prompt)
        except (getpass.GetPassWarning, EOFError) as exc:
            raise ValueError("a terminal with hidden input is required") from exc


def decode_psk(text):
    if not re.fullmatch(r"(?:[a-fA-F0-9]{2}){16,64}", text):
        raise ValueError("expected 16-64 key bytes encoded as hexadecimal without spaces")
    return bytes.fromhex(text)


def parse_identity(text):
    if not text or '\0' in text or len(text.encode('utf-8')) > 128:
        raise argparse.ArgumentTypeError('PSK identity must be 1-128 UTF-8 bytes and contain no NUL')
    return text


def key_file_crypto():
    try:
        from cryptography.exceptions import InvalidTag
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError:
        lib = pathlib.Path(__file__).with_name("zephyr_aesgcm.py")
        spec = importlib.util.spec_from_file_location("zephyr_aesgcm", lib)
        if spec is None or spec.loader is None or not lib.is_file():
            raise ValueError("encrypted key support is not installed") from None
        fallback = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fallback)
        return fallback.AESGCM, fallback.InvalidTag
    return AESGCM, InvalidTag


def derive_key(passphrase, salt):
    return hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, PBKDF2_ITERATIONS, 32)


def save_psk(path):
    if os.path.lexists(path):
        raise ValueError("key-file path already exists; choose a new path")
    aes_gcm, _ = key_file_crypto()
    psk = decode_psk(secret("Board PSK (hex): "))
    passphrase = secret("New key-file passphrase: ")
    if len(passphrase) < 12:
        raise ValueError("use a key-file passphrase of at least 12 characters")
    if passphrase != secret("Confirm passphrase: "):
        raise ValueError("passphrases do not match")
    salt, nonce = os.urandom(SALT_LENGTH), os.urandom(NONCE_LENGTH)
    header = KEY_FILE_MAGIC + salt + nonce
    encrypted = header + aes_gcm(derive_key(passphrase, salt)).encrypt(nonce, psk, header)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    try:
        with os.fdopen(fd, "wb") as dest:
            dest.write(encrypted)
    except OSError:
        path.unlink(missing_ok=True)
        raise


def load_psk(path):
    if path is None:
        return decode_psk(secret("Board PSK (hex): "))
    aes_gcm, invalid_tag = key_file_crypto()
    minimum = HEADER_LENGTH + TAG_LENGTH + 16
    maximum = HEADER_LENGTH + TAG_LENGTH + 64
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) |
                 getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
    with os.fdopen(fd, "rb") as src:
        info = os.fstat(src.fileno())
        if not stat.S_ISREG(info.st_mode) or not minimum <= info.st_size <= maximum:
            raise ValueError("expected a small regular encrypted PSK file (not a plaintext key)")
        if os.name == "posix" and (stat.S_IMODE(info.st_mode) & 0o077 or info.st_uid != os.getuid()):
            raise ValueError("use an app-owned key file with chmod 600 under Termux's private $HOME")
        payload = src.read(maximum + 1)
    if not minimum <= len(payload) <= maximum or not payload.startswith(KEY_FILE_MAGIC):
        raise ValueError("unknown encrypted PSK file format")
    header, ciphertext = payload[:HEADER_LENGTH], payload[HEADER_LENGTH:]
    salt = header[len(KEY_FILE_MAGIC):-NONCE_LENGTH]
    nonce = header[-NONCE_LENGTH:]
    passphrase = secret("Key-file passphrase: ")
    try:
        return aes_gcm(derive_key(passphrase, salt)).decrypt(nonce, ciphertext, header)
    except invalid_tag as exc:
        raise ValueError("key file authentication failed (wrong passphrase or damaged file)") from exc


def tls_context(psk, identity=IDENTITY):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    # This specific PSK-only suite authenticates the peer without a certificate.
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.set_ciphers(CIPHER)
    ctx.set_psk_client_callback(lambda _hint: (identity, psk))
    return ctx


def match_prompt(data, expected_prompt=None):
    """Find a supported prompt at a line boundary at the end of the response."""
    prompts = PROMPTS if expected_prompt is None else (expected_prompt,)
    return next((prompt for prompt in prompts if data == prompt or data.endswith(b"\n" + prompt)), None)


def _read_prompt(tls, *, display_prompt, expected_prompt=None):
    pending = b""
    keep = max(map(len, PROMPTS)) + 1
    while chunk := tls.recv(4096):
        combined = pending + chunk
        prompt = match_prompt(combined, expected_prompt)
        if display_prompt:
            output = chunk
        elif prompt:
            # Readline must render the prompt itself to know the command's starting column.
            output = combined[:-len(prompt)]
        else:
            output = combined[:-keep]
        if output:
            sys.stdout.buffer.write(output)
            sys.stdout.buffer.flush()
        if prompt:
            return prompt
        # Keep the preceding byte to distinguish the prompt from a result suffix.
        pending = combined[-keep:]
    raise ValueError("connection closed before the board prompt")


def read_prompt(tls, *, display_prompt=True, expected_prompt=None):
    _read_prompt(tls, display_prompt=display_prompt, expected_prompt=expected_prompt)


def connect(args):
    selection = getattr(args, 'lan_interface', None)
    if selection is None:
        return socket.create_connection((args.host, args.port), timeout=args.timeout)
    name, source = selection
    if not hasattr(socket, 'SO_BINDTODEVICE') or not re.fullmatch(r'[A-Za-z0-9_.-]{1,15}', name):
        raise ValueError('expected an available local Linux/Android interface')
    local = IPv4Interface(source)
    peer = IPv4Address(args.host)
    if (peer == local.ip or peer not in local.network or peer.is_multicast or peer.is_unspecified
            or (local.network.prefixlen < 31 and peer in (local.network.network_address, local.network.broadcast_address))):
        raise ValueError('interface selection requires a different unicast IPv4 on the same local subnet')
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.settimeout(args.timeout)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, name.encode('ascii') + b'\0')
        sock.bind((str(local.ip), 0))
        sock.connect((str(peer), args.port))
        return sock
    except BaseException:
        sock.close()
        raise


def interactive_commands(prompt=PROMPT):
    while True:
        try:
            yield input(prompt.decode('ascii'))
        except EOFError:
            return


def negotiate_terminal(tls):
    """After the initial prompt, return prefetched native bytes or None for old firmware."""
    tls.sendall(b":terminal-v1\n")
    reply = b""
    while chunk := tls.recv(4096):
        reply += chunk
        if reply.startswith(TERMINAL_ACK):
            return reply[len(TERMINAL_ACK):]
        if reply in LEGACY_REPLIES:
            return None
        if not (TERMINAL_ACK.startswith(reply) or any(legacy.startswith(reply) for legacy in LEGACY_REPLIES)):
            raise ValueError("unexpected Zephyr terminal negotiation response")
    raise ConnectionError("board closed during terminal negotiation")


class TerminalKeys:
    """Apply local terminal key conventions only outside bracketed paste."""
    def __init__(self):
        self.paste = False
        self.matched = 0

    def encode(self, data):
        outgoing = bytearray()
        for byte in data:
            if not self.paste:
                if byte == 0x1d:
                    return bytes(outgoing), True
                # Match direct/LF miniterm: Backspace is BS and Enter is LF.
                if byte == 0x7f:
                    byte = 0x08
                elif byte == 13:
                    byte = 10
            marker = b'\x1b[201~' if self.paste else b'\x1b[200~'
            if byte == marker[self.matched]:
                self.matched += 1
                if self.matched == len(marker):
                    self.paste = not self.paste
                    self.matched = 0
            else:
                self.matched = int(byte == 0x1b)
            outgoing.append(byte)
        return bytes(outgoing), False


def relay_terminal(tls, initial, write, *, input_fd=None, poll_input=None):
    """Run the terminal with one SSL owner and bounded queued input.

    POSIX input is selectable. Win32 console input is polled by the same owner
    so remote EOF never leaves a blocked reader competing with the parent shell.
    """
    original_timeout = tls.gettimeout()
    try:
        tls.setblocking(False)
        write(initial)
        keys = TerminalKeys()
        queued = bytearray()
        sending = b""
        write_wait = None
        read_on_write = False
        while True:
            readers = [] if input_fd is None else [input_fd]
            if write_wait == 'read' or (write_wait is None and not read_on_write):
                readers.append(tls)
            want_write = read_on_write or ((sending or queued) and write_wait != 'read')
            buffered = write_wait is None and not read_on_write and tls.pending() > 0
            timeout = 0 if buffered else .02 if poll_input is not None else None
            readable, writable, _ = select.select(readers, [tls] if want_write else [], [], timeout)

            # Keep watching local input even during SSL retry. An explicit
            # exit (or stdin EOF) never waits for the blocked TLS operation.
            exiting = False
            if input_fd in readable:
                data = os.read(input_fd, 4096)
                exiting = not data
            else:
                data = poll_input() if poll_input is not None else b""
            if data:
                data, exiting = keys.encode(data)
            if exiting and (write_wait is not None or read_on_write):
                return
            if len(sending) + len(queued) + len(data) > 64 * 1024:
                if exiting:
                    return
                # Don't truncate a command or drop a bracketed-paste delimiter
                # and then continue sending as if the stream were still intact.
                raise ConnectionError('terminal input buffer is full; peer is not keeping up')
            queued.extend(data)

            if not exiting and write_wait is None and (tls in readable or buffered or (read_on_write and writable)):
                try:
                    data = tls.recv(4096)
                except ssl.SSLWantReadError:
                    read_on_write = False
                except ssl.SSLWantWriteError:
                    read_on_write = True
                else:
                    if not data:
                        return
                    read_on_write = False
                    write(data)

            if (read_on_write or (write_wait == 'read' and tls not in readable)
                    or (write_wait == 'write' and tls not in writable)):
                continue
            while sending or queued:
                if not sending:
                    sending = bytes(queued[:4096])
                    del queued[:len(sending)]
                # A WANT_* retry must use the same bytes, even if more
                # keystrokes were queued while the socket was blocked.
                try:
                    count = tls.send(sending)
                except ssl.SSLWantReadError:
                    write_wait = 'read'
                    break
                except ssl.SSLWantWriteError:
                    write_wait = 'write'
                    break
                except ssl.SSLZeroReturnError:
                    return
                if not count:
                    return
                sending = sending[count:]
                write_wait = None
                if not exiting:
                    break  # Give inbound data and console input another turn.
            if exiting:
                return  # Best-effort nonblocking send of bytes before Ctrl+].
    finally:
        tls.settimeout(original_timeout)


def posix_terminal(tls, initial):
    import termios
    import tty

    def write(data):
        if data:
            sys.stdout.buffer.write(data)
            sys.stdout.buffer.flush()

    fd = sys.stdin.fileno()
    original = termios.tcgetattr(fd)
    print("[TLS PSK terminal; Ctrl+] exits]", file=sys.stderr, flush=True)
    try:
        # Keep typeahead and disable both kernel editing and output CR/LF conversion.
        tty.setraw(fd, termios.TCSANOW)
        relay_terminal(tls, initial, write, input_fd=fd)
    finally:
        termios.tcsetattr(fd, termios.TCSANOW, original)


def session(args, psk):
    interactive = args.command is None and sys.stdin.isatty() and sys.stdout.isatty()
    # The pre-upgrade Keystore launcher supplies no mode. It must keep working
    # while the module is replaced first; current entry points pass mode explicitly.
    mode = getattr(args, 'mode', 'legacy')
    raw = mode == 'raw'
    if raw and not interactive:
        raise ValueError("raw TLS mode requires interactive stdin and stdout; omit --command")
    with connect(args) as sock:
        with tls_context(psk, getattr(args, 'psk_identity', IDENTITY)).wrap_socket(sock) as tls:
            if tls.version() != "TLSv1.2" or tls.cipher()[0] != CIPHER:
                raise ValueError("unexpected TLS version or cipher; no commands sent")
            if raw:
                posix_terminal(tls, b"")
                return
            # Only detect the dialect at startup; the other prompt may be command output.
            prompt = _read_prompt(tls, display_prompt=not interactive)
            if interactive:
                if mode == 'zephyr':
                    initial = negotiate_terminal(tls)
                    if initial is None:
                        raise ValueError(LEGACY_NOTICE)
                    posix_terminal(tls, initial)
                    return
                try:
                    import readline
                except ImportError:
                    raise ValueError('interactive Zephyr Wi-Fi requires Python with readline') from None
                readline.parse_and_bind(r'"\C-h": backward-delete-char')
                readline.parse_and_bind(r'"\C-?": backward-delete-char')
                print("[TLS 1.2 PSK shell; Ctrl-D or Ctrl-C exits]", file=sys.stderr)
                commands = interactive_commands(prompt)
            elif args.command is None:
                commands = (line.rstrip("\r\n") for line in sys.stdin)
            else:
                commands = args.command
            for command in commands:
                data = command.encode('utf-8')
                if len(data) > 191 or any(c < 32 or c == 127 for c in data):
                    raise ValueError("each command must be one text line, at most 191 UTF-8 bytes, without control bytes")
                tls.sendall(data + b"\n")
                read_prompt(tls, display_prompt=not interactive, expected_prompt=prompt)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="zephyr-wifi", description=__doc__)
    parser.add_argument("--host", help="board's LAN IP or hostname (required to connect)")
    parser.add_argument("--lan-interface", nargs=2, metavar=('NAME', 'SOURCE/PREFIX'),
                        help="confine this socket to the named interface and local IPv4 subnet")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--mode", choices=("zephyr", "legacy", "raw"), default="zephyr",
                        help="legacy: line editor; raw: TLS terminal from byte zero without Zephyr negotiation")
    parser.add_argument('--psk-identity', type=parse_identity, default=IDENTITY, help='public TLS PSK identity')
    parser.add_argument("--timeout", type=float, default=10.0, help="I/O timeout in seconds (default 10)")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--psk-file", type=pathlib.Path, help="encrypted PSK file; prompts for passphrase")
    group.add_argument("--encrypt-psk", type=pathlib.Path, metavar="FILE", help="create a private encrypted key file interactively")
    parser.add_argument("--command", action="append", help="send a nonsecret single line (repeatable); omit for interactive use")
    args = parser.parse_args(argv)
    if args.encrypt_psk is not None and (args.host is not None or args.command is not None or args.lan_interface is not None):
        parser.error("--encrypt-psk does not connect to the board")
    if args.encrypt_psk is None and not args.host:
        parser.error("--host is required to connect (no default address)")
    if not 1 <= args.port <= 65535 or not 0 < args.timeout <= 3600:
        parser.error("port must be 1-65535 and timeout must be positive and at most 3600 seconds")
    if args.mode == 'raw' and (args.command is not None or not (sys.stdin.isatty() and sys.stdout.isatty())):
        parser.error('raw mode requires interactive stdin and stdout; omit --command')
    try:
        if args.encrypt_psk is not None:
            save_psk(args.encrypt_psk)
        else:
            if not getattr(ssl, "HAS_PSK", False):
                raise ValueError("Python 3.13+ with OpenSSL PSK support is required")
            session(args, load_psk(args.psk_file))
    except KeyboardInterrupt:
        print(file=sys.stderr)
        return 130
    except (OSError, ValueError) as exc:
        print(f"zephyr-wifi: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
