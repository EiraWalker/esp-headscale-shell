"""Line-oriented Zephyr shell over TLS 1.2 (external PSK, no plaintext mode)."""

import argparse
import getpass
import hashlib
import importlib.util
from ipaddress import IPv4Address, IPv4Interface
import os
import pathlib
import re
import socket
import ssl
import stat
import sys
import warnings

IDENTITY = "zephyr-shell"  # Public TLS key selector, not a username/password.
CIPHER = "PSK-AES128-GCM-SHA256"
PROMPT = b"zephyr> "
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


def tls_context(psk):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    # This specific PSK-only suite authenticates the peer without a certificate.
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.set_ciphers(CIPHER)
    ctx.set_psk_client_callback(lambda _hint: (IDENTITY, psk))
    return ctx


def read_prompt(tls, *, display_prompt=True):
    pending = b""
    keep = len(PROMPT) + 1
    while chunk := tls.recv(4096):
        combined = pending + chunk
        complete = combined == PROMPT or combined.endswith(b"\n" + PROMPT)
        if display_prompt:
            output = chunk
        elif complete:
            # Readline must render the prompt itself to know the command's starting column.
            output = combined[:-len(PROMPT)]
        else:
            output = combined[:-keep]
        if output:
            sys.stdout.buffer.write(output)
            sys.stdout.buffer.flush()
        if complete:
            return
        # Keep the preceding byte to distinguish the prompt from a result suffix.
        pending = combined[-keep:]
    raise ValueError("connection closed before the Zephyr prompt")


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


def interactive_commands():
    while True:
        try:
            yield input(PROMPT.decode('ascii'))
        except EOFError:
            return


def session(args, psk):
    interactive = args.command is None and sys.stdin.isatty() and sys.stdout.isatty()
    with connect(args) as sock:
        with tls_context(psk).wrap_socket(sock) as tls:
            if tls.version() != "TLSv1.2" or tls.cipher()[0] != CIPHER:
                raise ValueError("unexpected TLS version or cipher; no commands sent")
            if interactive:
                try:
                    import readline
                except ImportError:
                    raise ValueError('interactive Zephyr Wi-Fi requires Python with readline') from None
                readline.parse_and_bind(r'"\C-h": backward-delete-char')
                readline.parse_and_bind(r'"\C-?": backward-delete-char')
                print("[TLS 1.2 PSK shell; Ctrl-D or Ctrl-C exits]", file=sys.stderr)
                commands = interactive_commands()
            elif args.command is None:
                commands = (line.rstrip("\r\n") for line in sys.stdin)
            else:
                commands = args.command
            read_prompt(tls, display_prompt=not interactive)
            for command in commands:
                data = command.encode('utf-8')
                if len(data) > 191 or any(c < 32 or c == 127 for c in data):
                    raise ValueError("each command must be one text line, at most 191 UTF-8 bytes, without control bytes")
                tls.sendall(data + b"\n")
                read_prompt(tls, display_prompt=not interactive)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="zephyr-wifi", description=__doc__)
    parser.add_argument("--host", help="board's LAN IP or hostname (required to connect)")
    parser.add_argument("--lan-interface", nargs=2, metavar=('NAME', 'SOURCE/PREFIX'),
                        help="confine this socket to the named interface and local IPv4 subnet")
    parser.add_argument("--port", type=int, default=2323)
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
