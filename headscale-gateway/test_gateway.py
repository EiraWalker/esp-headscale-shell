"""Loopback fixtures only; no Tailnet, board, or real credentials required."""

import asyncio
from contextlib import suppress
import http.client
import os
from pathlib import Path
import shutil
import ssl
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import gateway


TEST_KEY = bytes(range(32))


async def read_exactly(reader, size):
    return await asyncio.wait_for(reader.readexactly(size), 3)


async def close_stream(writer):
    writer.close()
    with suppress(OSError, TimeoutError):
        await asyncio.wait_for(writer.wait_closed(), 1)


@unittest.skipUnless(getattr(ssl, "HAS_PSK", False), "Python 3.13+ with TLS-PSK required")
class LocalGatewayTests(unittest.IsolatedAsyncioTestCase):
    async def start_board(self, handler, *, key=TEST_KEY):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_2
        context.set_ciphers("PSK-AES128-GCM-SHA256")
        context.set_psk_server_callback(lambda identity: key if identity == "zephyr-shell" else b"")
        running, errors = set(), []

        async def serve(reader, writer):
            task = asyncio.current_task()
            running.add(task)
            try:
                tls = writer.get_extra_info("ssl_object")
                self.assertEqual(tls.version(), "TLSv1.2")
                self.assertEqual(tls.cipher()[0], "PSK-AES128-GCM-SHA256")
                await handler(reader, writer)
            except Exception as error:
                errors.append(error)
                raise
            finally:
                await close_stream(writer)
                running.discard(task)

        server = await asyncio.start_server(serve, "127.0.0.1", 0, ssl=context,
                                            ssl_handshake_timeout=1, ssl_shutdown_timeout=0.3)

        async def finish():
            server.close()
            await asyncio.wait_for(server.wait_closed(), 2)
            await asyncio.gather(*running, return_exceptions=True)
            if errors:
                raise errors[0]

        self.addAsyncCleanup(finish)
        return server.sockets[0].getsockname()[1]

    async def start_gateway(self, *, board_shell_port, board_http_port=None, key=TEST_KEY):
        service = gateway.Gateway("127.0.0.1", key,
                                  board_shell_port=board_shell_port,
                                  board_http_port=board_http_port or board_shell_port,
                                  shell_port=0, http_port=0)
        await service.start()
        self.addAsyncCleanup(service.close)
        return service

    async def connect_client(self, endpoint):
        self.assertEqual(endpoint[0], "127.0.0.1")
        reader, writer = await asyncio.wait_for(asyncio.open_connection(*endpoint), 3)
        self.addAsyncCleanup(close_stream, writer)
        return reader, writer

    async def test_telnet_negotiates_and_transports_native_editor_bytes(self):
        async def board(reader, writer):
            writer.write(b"zep")
            await writer.drain()
            await asyncio.sleep(0.01)
            writer.write(b"hyr> ")
            self.assertEqual(await read_exactly(reader, 13), b":terminal-v1\n")
            writer.write(b"ZEPHYR ")
            await writer.drain()
            await asyncio.sleep(0.01)
            writer.write(b"TERMINAL 1\r\n\x1b[32mzephyr> ")
            expected = b"ab\x1b[D\t\x7f\xff\nnext\n\x03"
            self.assertEqual(await read_exactly(reader, len(expected)), expected)
            writer.write(b"\x1b[2K\r")
            await writer.drain()
            await asyncio.sleep(0.01)
            writer.write(b"redraw\xff\r")
            await writer.drain()
            await asyncio.sleep(0.01)
            writer.write(b"\nzephyr> ")
            await writer.drain()

        board_port = await self.start_board(board)
        service = await self.start_gateway(board_shell_port=board_port)
        client, send = await self.connect_client(service.shell_address)
        negotiation = b"\xff\xfb\x01\xff\xfb\x03\xff\xfd\x03"
        expected = negotiation + b"\x1b[32mzephyr> "
        self.assertEqual(await read_exactly(client, len(expected)), expected)
        send.write(b"\xff\xfd\x01\xff\xfd\x03\xff\xfb\x03")  # DO ECHO/SGA, WILL SGA.
        send.write(b"\xff\xfb\x18\xff\xfd\x00")  # Reject terminal-type and binary.
        await send.drain()
        self.assertEqual(await read_exactly(client, 6), b"\xff\xfe\x18\xff\xfc\x00")
        # A standards-speaking client quotes data IAC and puts CRLF/CRNUL on the wire.
        # Fragment verbs, the SB terminator, quoted IAC, and both CR pairs.
        for chunk in (b"ab\xff", b"\xfa\x18ignored\xff", b"\xffxyz\xff", b"\xf0\x1b[D\t\x7f\xff",
                      b"\xff\r", b"\xff", b"\xf1\nnext\r", b"\x00\xff", b"\xf4"):
            send.write(chunk)
            await send.drain()
            await asyncio.sleep(0.005)
        expected = b"\x1b[2K\r\x00redraw\xff\xff\r\nzephyr> "
        self.assertEqual(await read_exactly(client, len(expected)), expected)
        self.assertEqual(await asyncio.wait_for(client.read(), 3), b"")

    async def test_shutdown_closes_live_board_shell_and_both_listeners(self):
        board_closed = asyncio.Event()

        async def board(reader, writer):
            writer.write(b"zephyr> ")
            self.assertEqual(await read_exactly(reader, 13), b":terminal-v1\n")
            writer.write(b"ZEPHYR TERMINAL 1\r\nzephyr> ")
            self.assertEqual(await asyncio.wait_for(reader.read(), 3), b"")
            board_closed.set()

        service = await self.start_gateway(board_shell_port=await self.start_board(board))
        shell, http = service.shell_address, service.http_address
        client, _ = await self.connect_client(shell)
        self.assertTrue((await read_exactly(client, 17)).endswith(b"zephyr> "))
        await asyncio.wait_for(service.close(), 2)
        await asyncio.wait_for(board_closed.wait(), 2)
        with suppress(ConnectionResetError):
            self.assertEqual(await asyncio.wait_for(client.read(), 2), b"")
        for endpoint in shell, http:
            with self.assertRaises(OSError):
                await asyncio.wait_for(asyncio.open_connection(*endpoint), 2)

    async def fetch_raw(self, endpoint, data):
        client, send = await self.connect_client(endpoint)
        try:
            send.write(data)
            await send.drain()
            return await asyncio.wait_for(client.read(), 3)
        finally:
            await close_stream(send)

    async def test_http_serves_the_real_board_page_to_an_http_client(self):
        body = b"<!doctype html><h1>Zephyr</h1>"

        async def board(reader, writer):
            self.assertEqual(await reader.readuntil(b"\r\n\r\n"),
                             b"GET /status?view=full HTTP/1.1\r\nHost: zephyr\r\nConnection: close\r\n\r\n")
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n"
                         b"Content-Length: %d\r\nConnection: close\r\n\r\n%s" % (len(body), body))
            await writer.drain()

        async def shell(_reader, _writer):
            self.fail("HTTP used the shell's upstream port")

        service = await self.start_gateway(board_shell_port=await self.start_board(shell),
                                           board_http_port=await self.start_board(board))

        def fetch():
            client = http.client.HTTPConnection(*service.http_address, timeout=3)
            try:
                client.request("GET", "/status?view=full", headers={"Cookie": "not-for-the-board"})
                response = client.getresponse()
                return (response.status, response.getheader("Content-Type"),
                        response.getheader("X-Content-Type-Options"), response.read())
            finally:
                client.close()

        self.assertEqual(await asyncio.to_thread(fetch), (200, "text/html; charset=utf-8", "nosniff", body))

    async def test_http_rejects_non_get_non_origin_and_request_bodies_before_tls(self):
        async def board(_reader, _writer):
            self.fail("invalid HTTP request contacted the board")

        service = await self.start_gateway(board_shell_port=await self.start_board(board))
        for request, status in (
            (b"POST / HTTP/1.1\r\nHost: node\r\n\r\n", b"405"),
            (b"HEAD / HTTP/1.1\r\nHost: node\r\n\r\n", b"405"),
            (b"GET http://node/ HTTP/1.1\r\nHost: node\r\n\r\n", b"400"),
            (b"GET //node/path HTTP/1.1\r\nHost: node\r\n\r\n", b"400"),
            (b"GET / HTTP/1.1\r\nHost: node\r\nContent-Length: 1\r\n\r\nx", b"400"),
            (b"GET / HTTP/1.1\r\nHost: node\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", b"400"),
            (b"GET / HTTP/1.1\r\nHost: node\r\nX-Test: " + b"a" * 8193 + b"\r\n\r\n", b"431"),
        ):
            with self.subTest(request=request[:40]):
                response = await self.fetch_raw(service.http_address, request)
                self.assertEqual(response.split(b" ")[1], status)
                if status == b"405":
                    self.assertIn(b"\r\nAllow: GET\r\n", response)

    async def test_wrong_psk_cannot_open_either_board_service(self):
        async def board(_reader, _writer):
            self.fail("wrong PSK reached the selected application")

        asyncio.get_running_loop().set_debug(False)  # Expected server-side SSL handshake failure.
        service = await self.start_gateway(board_shell_port=await self.start_board(board), key=b"x" * 32)
        client, _ = await self.connect_client(service.shell_address)
        self.assertEqual(await asyncio.wait_for(client.read(), 3), b"")
        http = await self.fetch_raw(service.http_address, b"GET / HTTP/1.0\r\n\r\n")
        self.assertTrue(http.startswith(b"HTTP/1.1 502 "))
        self.assertNotIn(b"ssl", http.lower())

    async def test_http_read_deadline_is_absolute_even_with_input_progress(self):
        async def board(_reader, _writer):
            self.fail("incomplete HTTP request contacted the board")

        service = await self.start_gateway(board_shell_port=await self.start_board(board))
        with mock.patch.object(gateway, "HTTP_HEADER_TIMEOUT", 0.3):
            reader, writer = await self.connect_client(service.http_address)
            writer.write(b"GET / HTTP/1.1\r\nHost: example")
            await writer.drain()

            async def drip():
                with suppress(OSError):
                    while True:
                        await asyncio.sleep(0.03)
                        writer.write(b"e")
                        await writer.drain()

            drip_task = asyncio.create_task(drip())
            try:
                http = await asyncio.wait_for(reader.read(), 1)
            finally:
                drip_task.cancel()
                with suppress(asyncio.CancelledError):
                    await drip_task
        self.assertTrue(http.startswith(b"HTTP/1.1 408 "))

    async def test_http_does_not_publish_a_truncated_board_response(self):
        async def board(reader, writer):
            await reader.readuntil(b"\r\n\r\n")
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort")
            await writer.drain()

        service = await self.start_gateway(board_shell_port=await self.start_board(board))
        http = await self.fetch_raw(service.http_address, b"GET / HTTP/1.0\r\n\r\n")
        self.assertTrue(http.startswith(b"HTTP/1.1 502 "))
        self.assertNotIn(b"short", http)

    @unittest.skipUnless(os.name == "posix" and (os.environ.get("ZEPHYR_TEST_TELNET") or shutil.which("telnet")),
                         "optional installed Telnet client and POSIX PTY unavailable")
    async def test_gnu_telnet_interacts_with_shell_over_a_pty(self):
        import errno
        import pty
        import select
        import time

        async def board(reader, writer):
            writer.write(b"zephyr> ")
            self.assertEqual(await read_exactly(reader, 13), b":terminal-v1\n")
            writer.write(b"ZEPHYR TERMINAL 1\r\n\x1b[32mzephyr> ")
            self.assertEqual(await read_exactly(reader, 7), b"version")
            self.assertEqual(await read_exactly(reader, 1), b"\n")
            writer.write(b"\r\nZephyr PTY fixture reply\r\n")
            await writer.drain()

        service = await self.start_gateway(board_shell_port=await self.start_board(board))
        executable = os.environ.get("ZEPHYR_TEST_TELNET") or shutil.which("telnet")
        assert executable is not None  # The decorator already requires the executable.

        def interact():
            master, slave = pty.openpty()  # pyright: ignore[reportAttributeAccessIssue]
            try:
                with subprocess.Popen([executable, service.shell_address[0], str(service.shell_address[1])],
                                      stdin=slave, stdout=slave, stderr=slave) as process:
                    os.close(slave)
                    slave = -1
                    transcript = bytearray()
                    submitted = False
                    deadline = time.monotonic() + 5
                    try:
                        while time.monotonic() < deadline and select.select([master], [], [],
                                                                            max(0, deadline - time.monotonic()))[0]:
                            try:
                                chunk = os.read(master, 4096)
                            except OSError as error:
                                if error.errno != errno.EIO:
                                    raise
                                break
                            if not chunk:
                                break
                            transcript.extend(chunk)
                            if not submitted and b"zephyr> " in transcript:
                                submitted = True
                                os.write(master, b"version\r")
                            if b"Zephyr PTY fixture reply" in transcript:
                                break
                    finally:
                        if process.poll() is None:
                            process.terminate()
                        try:
                            process.wait(timeout=1)
                        except subprocess.TimeoutExpired:
                            process.kill()
                            process.wait(timeout=1)
                    return bytes(transcript)
            finally:
                os.close(master)
                if slave >= 0:
                    os.close(slave)

        transcript = await asyncio.to_thread(interact)
        self.assertIn(b"\x1b[32mzephyr> ", transcript)
        self.assertIn(b"Zephyr PTY fixture reply", transcript)


class ConfigTests(unittest.TestCase):
    def test_loads_only_a_fixed_length_hex_psk_from_a_file(self):
        with tempfile.TemporaryDirectory() as work:
            file = Path(work) / "test.psk"
            file.write_bytes(TEST_KEY.hex().encode() + b"\n")
            file.chmod(0o600)
            self.assertEqual(gateway.load_psk(file), TEST_KEY)
            file.write_bytes(b"x" * 64)
            with self.assertRaisesRegex(ValueError, "64 hexadecimal"):
                gateway.load_psk(file)

    @unittest.skipUnless(os.name == "posix", "POSIX modes and symlinks required")
    def test_refuses_shared_symlink_and_non_regular_psk_files(self):
        with tempfile.TemporaryDirectory() as work:
            file = Path(work) / "test.psk"
            link = Path(work) / "link.psk"
            fifo = Path(work) / "fifo.psk"
            file.write_bytes(TEST_KEY.hex().encode())
            file.chmod(0o644)
            with self.assertRaises(ValueError):
                gateway.load_psk(file)
            file.chmod(0o600)
            link.symlink_to(file)
            os.mkfifo(fifo, 0o600)  # pyright: ignore[reportAttributeAccessIssue]
            for other in (link, fifo, Path(work)):
                with self.subTest(other=other.name), self.assertRaises(ValueError):
                    gateway.load_psk(other)

    def test_cli_invalid_key_has_no_secret_or_key_path_in_diagnostics(self):
        with tempfile.TemporaryDirectory() as work:
            file = Path(work) / "do-not-log-path.psk"
            file.write_bytes(b"do-not-log-test-secret")
            file.chmod(0o600)
            proc = subprocess.run([sys.executable, "-BS", gateway.__file__, "--board-host", "127.0.0.1",
                                   "--psk-file", str(file)], timeout=5, capture_output=True)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn(b"PSK file", proc.stderr)
            self.assertNotIn(b"do-not-log", proc.stderr)


if __name__ == "__main__":
    unittest.main()
