"""Fixed loopback Telnet/HTTP frontends for the Zephyr TLS-PSK services."""

import argparse
import asyncio
from http import HTTPStatus
import os
import re
import signal
import socket
import ssl
import stat
import sys


LOOPBACK = "127.0.0.1"
IDENTITY = "zephyr-shell"
CIPHER = "PSK-AES128-GCM-SHA256"
BOARD_SHELL_PORT, BOARD_HTTP_PORT = 2323, 8443
SHELL_PORT, HTTP_PORT = 10023, 10080
SETUP_TIMEOUT, IO_TIMEOUT, CLOSE_TIMEOUT = 5, 5, 1
SHELL_TIMEOUT = 3600
HTTP_HEADER_TIMEOUT, HTTP_BOARD_TIMEOUT = 5, 10
HTTP_CLOSE_GRACE = 0.2
CHUNK_SIZE, STREAM_LIMIT = 4096, 8192
HTTP_BODY_LIMIT = 65536

IAC, DONT, DO, WONT, WILL, SB = 255, 254, 253, 252, 251, 250
IP, SE = 244, 240
ECHO, SGA = 1, 3


class Telnet:
    """Incremental NVT data and option negotiation for a server-side editor."""

    def __init__(self):
        self.state = "data"
        self.verb = 0
        self.after_cr = False
        self.output_cr = False
        self.local = {ECHO: False, SGA: False}
        self.remote = {SGA: False}

    def greeting(self):
        return bytes((IAC, WILL, ECHO, IAC, WILL, SGA, IAC, DO, SGA))

    def option(self, code):
        if self.verb in (DO, DONT):
            options, allowed, offer, refuse, enable = self.local, (ECHO, SGA), WILL, WONT, DO
        else:
            options, allowed, offer, refuse, enable = self.remote, (SGA,), DO, DONT, WILL
        if self.verb == enable:
            if code not in allowed:
                return bytes((IAC, refuse, code))
            response = b"" if code in options else bytes((IAC, offer, code))
            options[code] = True
            return response
        if options.pop(code, False):
            return bytes((IAC, refuse, code))
        return b""

    def input(self, wire):
        data = bytearray()
        reply = bytearray()
        for byte in wire:
            if self.state == "option":
                reply.extend(self.option(byte))
                self.state = "data"
                continue
            if self.state == "subneg":
                if byte == IAC:
                    self.state = "subneg-iac"
                continue
            if self.state == "subneg-iac":
                self.state = "data" if byte == SE else "subneg"
                continue
            if self.state == "iac":
                self.state = "data"
                if byte in (DO, DONT, WILL, WONT):
                    self.verb = byte
                    self.state = "option"
                elif byte == SB:
                    self.state = "subneg"
                elif byte == IP:
                    data.append(3)  # TELNET Interrupt Process -> shell Ctrl-C.
                if byte != IAC:
                    continue
            elif byte == IAC:
                self.state = "iac"
                continue
            # A bare CR also submits; leave the flag set across IAC commands.
            if self.after_cr and byte in (0, 10):
                self.after_cr = False
                continue
            self.after_cr = byte == 13
            data.append(10 if self.after_cr else byte)
        return data, reply

    def output(self, data, *, final=False):
        if self.output_cr:
            data = b"\r" + data
        self.output_cr = not final and data.endswith(b"\r")
        if self.output_cr:
            data = data[:-1]
        return re.sub(rb"\r(?!\n)", b"\r\0", data).replace(b"\xff", b"\xff\xff")


def tls_context(key):
    if not getattr(ssl, "HAS_PSK", False):
        raise RuntimeError("Python 3.13+ with OpenSSL TLS-PSK support is required")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_2
    # Only the PSK-only suite is enabled, so certificates are not used.
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.set_ciphers(CIPHER)
    context.set_psk_client_callback(lambda _hint: (IDENTITY, key))
    return context


async def close_stream(writer):
    try:
        writer.close()
        async with asyncio.timeout(CLOSE_TIMEOUT):
            await writer.wait_closed()
    except asyncio.CancelledError:
        writer.transport.abort()
        raise
    except OSError:
        writer.transport.abort()


async def send(writer, data):
    if data:
        writer.write(data)
        async with asyncio.timeout(IO_TIMEOUT):
            await writer.drain()


class Gateway:
    """Own both listeners, a fixed board target, and bounded client lifetimes."""

    def __init__(self, board_host, key, *, board_shell_port=BOARD_SHELL_PORT,
                 board_http_port=BOARD_HTTP_PORT, shell_port=SHELL_PORT, http_port=HTTP_PORT):
        self.board_host = board_host
        self.board_shell_port = board_shell_port
        self.board_http_port = board_http_port
        self.shell_port = shell_port
        self.http_port = http_port
        self.context = tls_context(key)
        self.addresses = ()
        self.servers = []
        self.shell_sessions = set()
        self.http_sessions = set()
        self.closing = False

    @property
    def shell_address(self):
        return self.servers[0].sockets[0].getsockname()

    @property
    def http_address(self):
        return self.servers[1].sockets[0].getsockname()

    async def start(self):
        # Resolve administrator configuration once, before accepting clients.
        loop = asyncio.get_running_loop()
        self.addresses = await loop.getaddrinfo(self.board_host, None, type=socket.SOCK_STREAM,
                                                proto=socket.IPPROTO_TCP)
        try:
            for port, sessions, capacity, handler in (
                (self.shell_port, self.shell_sessions, 1, self.serve_shell),
                (self.http_port, self.http_sessions, 4, self.serve_http),
            ):
                def accept(reader, writer, sessions=sessions, capacity=capacity, handler=handler):
                    if self.closing or len(sessions) >= capacity:
                        writer.transport.abort()
                        return
                    task = asyncio.create_task(self.handle(reader, writer, handler))
                    sessions.add(task)
                    task.add_done_callback(sessions.discard)

                server = await asyncio.start_server(accept, LOOPBACK, port, limit=STREAM_LIMIT,
                                                    backlog=16, start_serving=False)
                self.servers.append(server)
            for server in self.servers:
                await server.start_serving()
        except BaseException:
            await self.close()
            raise

    async def close(self):
        self.closing = True
        for server in self.servers:
            server.close()
        # asyncio 3.13 Server owns late-accepted connections as well.
        for server in self.servers:
            server.abort_clients()
        tasks = self.shell_sessions | self.http_sessions
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        for server in self.servers:
            await server.wait_closed()

    @staticmethod
    async def handle(reader, writer, handler):
        try:
            await handler(reader, writer)
        except (OSError, EOFError, ValueError):
            # Peer errors are local to one connection. Do not log raw inputs or TLS errors.
            pass
        finally:
            await close_stream(writer)

    async def connect_board(self, port):
        loop = asyncio.get_running_loop()
        for family, kind, protocol, _, address in self.addresses:
            sock = socket.socket(family, kind, protocol)
            sock.setblocking(False)
            try:
                await loop.sock_connect(sock, (address[0], port, *address[2:]))
            except OSError:
                sock.close()
                continue
            except BaseException:
                sock.close()
                raise
            try:
                return await asyncio.open_connection(sock=sock, ssl=self.context, server_hostname="",
                                                     limit=STREAM_LIMIT, ssl_handshake_timeout=SETUP_TIMEOUT,
                                                     ssl_shutdown_timeout=CLOSE_TIMEOUT)
            except BaseException:
                sock.close()
                raise
        raise ConnectionError("board unreachable")

    async def serve_shell(self, client, client_writer):
        board_writer = None
        try:
            async with asyncio.timeout(SETUP_TIMEOUT):
                board, board_writer = await self.connect_board(self.board_shell_port)
                if await board.readexactly(8) != b"zephyr> ":
                    return
                await send(board_writer, b":terminal-v1\n")
                ack = b"ZEPHYR TERMINAL 1\r\n"
                if await board.readexactly(len(ack)) != ack:
                    return
            async with asyncio.timeout(SHELL_TIMEOUT):
                await relay_shell(client, client_writer, board, board_writer)
        finally:
            if board_writer is not None:
                await close_stream(board_writer)

    async def serve_http(self, client, client_writer):
        try:
            async with asyncio.timeout(HTTP_HEADER_TIMEOUT):
                target = await http_target(client)
        except (TimeoutError, EOFError, ValueError) as error:
            if isinstance(error, HTTPError):
                status = error.status
            elif isinstance(error, TimeoutError):
                status = HTTPStatus.REQUEST_TIMEOUT
            else:
                status = HTTPStatus.BAD_REQUEST
            await finish_http(client, client_writer, http_error(status))
            return

        board_writer = None
        try:
            async with asyncio.timeout(HTTP_BOARD_TIMEOUT):
                board, board_writer = await self.connect_board(self.board_http_port)
                # No caller-supplied header, authority, or trailing bytes reach the board.
                await send(board_writer, b"GET " + target + b" HTTP/1.1\r\nHost: zephyr\r\nConnection: close\r\n\r\n")
                response = await http_response(board)
        except TimeoutError:
            response = http_error(HTTPStatus.GATEWAY_TIMEOUT)
        except (OSError, EOFError, ValueError, asyncio.LimitOverrunError):
            response = http_error(HTTPStatus.BAD_GATEWAY)
        finally:
            if board_writer is not None:
                await close_stream(board_writer)
        await finish_http(client, client_writer, response)


async def relay_shell(client, client_writer, board, board_writer):
    telnet = Telnet()
    await send(client_writer, telnet.greeting())

    async def to_board():
        while chunk := await client.read(CHUNK_SIZE):
            data, reply = telnet.input(chunk)
            await send(client_writer, reply)
            await send(board_writer, data)

    async def to_client():
        while chunk := await board.read(CHUNK_SIZE):
            await send(client_writer, telnet.output(chunk))
        await send(client_writer, telnet.output(b"", final=True))

    tasks = [asyncio.create_task(to_board()), asyncio.create_task(to_client())]
    try:
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in done:
            task.result()
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


TOKEN = rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+"
HEADER = re.compile(rb"(" + TOKEN + rb"):([\t\x20-\x7e\x80-\xff]*)")
REQUEST_LINE = re.compile(rb"(" + TOKEN + rb") ([^ ]+) (HTTP/1\.[01])")
ORIGIN_TARGET = re.compile(rb"/(?!/)(?:[A-Za-z0-9._~!$&'()*+,;=:@/?-]|%[0-9A-Fa-f]{2})*")
HOST = re.compile(rb"(?:[A-Za-z0-9_.-]+|\[[A-Za-z0-9.:_-]+\])(?::[0-9]+)?")
STATUS_LINE = re.compile(rb"HTTP/1\.[01] ([2-5][0-9]{2})(?: [\t\x20-\x7e\x80-\xff]*)?")


class HTTPError(ValueError):
    def __init__(self, status):
        self.status = status


async def http_head(reader):
    first, *lines = (await reader.readuntil(b"\r\n\r\n"))[:-4].split(b"\r\n")
    headers = {}
    for line in lines:
        match = HEADER.fullmatch(line)
        if not match:
            raise ValueError("invalid HTTP header")
        name, value = match.groups()
        headers.setdefault(name.lower(), []).append(value.strip(b" \t"))
    return first, headers


async def http_target(reader):
    try:
        line, headers = await http_head(reader)
    except asyncio.LimitOverrunError:
        raise HTTPError(HTTPStatus.REQUEST_HEADER_FIELDS_TOO_LARGE) from None
    request = REQUEST_LINE.fullmatch(line)
    if not request:
        raise ValueError("invalid request line")
    method, target, version = request.groups()
    if method != b"GET":
        raise HTTPError(HTTPStatus.METHOD_NOT_ALLOWED)
    host = headers.get(b"host", [])
    if (not ORIGIN_TARGET.fullmatch(target) or len(host) > 1
            or (host and not HOST.fullmatch(host[0])) or (not host and version == b"HTTP/1.1")):
        raise ValueError("invalid target or host")
    if headers.keys() & {b"transfer-encoding", b"upgrade", b"expect"}:
        raise ValueError("unsupported request framing")
    lengths = headers.get(b"content-length", [b"0"])
    if len(lengths) != 1 or not re.fullmatch(rb"0+", lengths[0]):
        raise ValueError("request body is not supported")
    return target


def http_message(status, body, fields=b""):
    try:
        reason = HTTPStatus(status).phrase.encode("ascii")
    except ValueError:
        reason = b""
    length = b"" if status in (204, 304) else b"Content-Length: %d\r\n" % len(body)
    return (b"HTTP/1.1 %03d %s\r\nConnection: close\r\nX-Content-Type-Options: nosniff\r\n%s%s\r\n%s"
            % (status, reason, length, fields, body))


def http_error(status):
    fields = b"Content-Type: text/plain; charset=utf-8\r\nCache-Control: no-store\r\n"
    if status == HTTPStatus.METHOD_NOT_ALLOWED:
        fields += b"Allow: GET\r\n"
    return http_message(status, (status.phrase + "\n").encode("ascii"), fields)


async def http_response(reader):
    line, headers = await http_head(reader)
    match = STATUS_LINE.fullmatch(line)
    if not match or headers.keys() & {b"transfer-encoding", b"content-encoding", b"upgrade"}:
        raise ValueError("unsupported board HTTP response")
    status = int(match[1])
    lengths = headers.get(b"content-length", [])
    if len(lengths) > 1 or (lengths and not re.fullmatch(rb"[0-9]+", lengths[0])):
        raise ValueError("invalid response content length")

    if status in (204, 205, 304):
        body = b""
    elif lengths:
        size = int(lengths[0].lstrip(b"0") or b"0")
        if size > HTTP_BODY_LIMIT:
            raise ValueError("response is too large")
        body = await reader.readexactly(size)
    else:
        # A close-delimited response is allowed, but never buffer beyond the limit.
        buffered = bytearray()
        while chunk := await reader.read(min(CHUNK_SIZE, HTTP_BODY_LIMIT + 1 - len(buffered))):
            buffered.extend(chunk)
            if len(buffered) > HTTP_BODY_LIMIT:
                raise ValueError("response is too large")
        body = bytes(buffered)

    fields = b""
    for name in (b"Content-Type", b"Cache-Control"):
        values = headers.get(name.lower())
        if values:
            fields += name + b": " + values[0] + b"\r\n"
    return http_message(status, body, fields)


async def finish_http(client, writer, response):
    await send(writer, response)
    # Send FIN before closing the read side; unread bytes can make close reset
    # the connection and destroy the response (e.g., on a timed-out request).
    writer.write_eof()
    try:
        async with asyncio.timeout(HTTP_CLOSE_GRACE):
            await client.readexactly(STREAM_LIMIT)
    except (OSError, EOFError):
        pass


def load_psk(path):
    """Read a hex-encoded 32-byte PSK without reporting its value or path."""
    flags = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
             | getattr(os, "O_BINARY", 0))
    fd = None
    try:
        if not hasattr(os, "O_NOFOLLOW") and not stat.S_ISREG(os.lstat(path).st_mode):
            raise ValueError("PSK file must be a regular file")
        fd = os.open(path, flags)
        metadata = os.fstat(fd)
        if not stat.S_ISREG(metadata.st_mode):
            raise ValueError("PSK file must be a regular file")
        if os.name == "posix" and (metadata.st_mode & 0o077 or metadata.st_uid != os.geteuid()):
            raise ValueError("PSK file needs owner-only permissions and must belong to the gateway user")
        with os.fdopen(fd, "rb", closefd=False) as file:
            data = file.read(67)
    except OSError:
        raise ValueError("PSK file could not be opened or read as a regular file") from None
    finally:
        if fd is not None:
            os.close(fd)
    if not re.fullmatch(rb"[0-9A-Fa-f]{64}(?:\r?\n)?", data):
        raise ValueError("PSK file must contain 64 hexadecimal digits and an optional final newline")
    return bytes.fromhex(data[:64].decode("ascii"))


def port_number(text):
    try:
        port = int(text)
    except ValueError:
        port = 0
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("port must be between 1 and 65535")
    return port


async def run_gateway(service):
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    # asyncio.run handles Ctrl-C; service managers normally send SIGTERM on Linux.
    handles_term = os.name == "posix"
    if handles_term:
        loop.add_signal_handler(signal.SIGTERM, stop.set)
    try:
        await service.start()
        print(f"Telnet {LOOPBACK}:{service.shell_address[1]}; HTTP {LOOPBACK}:{service.http_address[1]}", flush=True)
        await stop.wait()
    finally:
        await service.close()
        if handles_term:
            loop.remove_signal_handler(signal.SIGTERM)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--board-host", required=True, help="administrator-selected Zephyr address or DNS name")
    parser.add_argument("--board-shell-port", type=port_number, default=BOARD_SHELL_PORT,
                        help=f"Zephyr native shell TLS port (default {BOARD_SHELL_PORT})")
    parser.add_argument("--board-http-port", type=port_number, default=BOARD_HTTP_PORT,
                        help=f"Zephyr HTTP TLS port (default {BOARD_HTTP_PORT})")
    parser.add_argument("--shell-port", type=port_number, default=SHELL_PORT,
                        help=f"Telnet port on {LOOPBACK} (default {SHELL_PORT})")
    parser.add_argument("--http-port", type=port_number, default=HTTP_PORT,
                        help=f"HTTP port on {LOOPBACK} (default {HTTP_PORT})")
    parser.add_argument("--psk-file", required=True, metavar="PATH",
                        help="file containing 64 hexadecimal digits (mode 0600 or 0400 on POSIX)")
    args = parser.parse_args(argv)
    if args.shell_port == args.http_port:
        parser.error("the loopback Telnet and HTTP ports must differ")
    try:
        key = load_psk(args.psk_file)
    except ValueError as error:
        print(f"gateway: {error}", file=sys.stderr)
        return 2
    try:
        asyncio.run(run_gateway(Gateway(args.board_host, key, board_shell_port=args.board_shell_port,
                                         board_http_port=args.board_http_port, shell_port=args.shell_port,
                                         http_port=args.http_port)))
    except KeyboardInterrupt:
        return 0
    except (OSError, ValueError, RuntimeError):
        print("gateway: startup failed; check the board host, loopback ports, and Python/OpenSSL TLS-PSK support",
              file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
