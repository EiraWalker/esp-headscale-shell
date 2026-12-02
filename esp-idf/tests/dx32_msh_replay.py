# SPDX-License-Identifier: Apache-2.0
"""Bumble DX32 profile driven by byte-exact Renode USART1 captures, not a live MSH."""
import asyncio
from concurrent.futures import Future
from contextlib import closing, contextmanager
from importlib.metadata import version
import json
import socket
from threading import Thread

# The pinned Bumble package lives in the isolated Linux test environment.
from bumble.link import LocalLink  # pyright: ignore[reportMissingImports]
from bumble.transport.tcp_server import open_tcp_server_transport_with_socket  # pyright: ignore[reportMissingImports]
from run_esp_emu_dx32 import CENTRAL, DECOY, TARGET, Peripheral, VirtualController, verify_discovery
from run_msh_source import STEPS, sha, verify


def capture_steps(path):
    receipt = json.loads((path / 'summary.json').read_text(encoding='utf-8'))
    if receipt['result'] != 'PASS' or receipt['coverage'] != 'Renode USART1 only; no Bluetooth':
        raise ValueError('expected verified Renode USART1 evidence')
    if any(receipt['output_sha256'][name] != actual for name, actual in verify(path).items()):
        raise ValueError('Renode UART output digest mismatch')
    steps = []
    for name, sent, _ in STEPS:
        input_name = f'{name}.input.bin'
        output_name = f'{name}.uart'
        observed = (path / input_name).read_bytes()
        result = (path / output_name).read_bytes()
        if sent != observed or receipt['input_sha256'][input_name] != sha(observed):
            raise ValueError(f'UART input digest/contract mismatch: {name}')
        if receipt['output_sha256'][output_name] != sha(result):
            raise ValueError(f'UART output digest mismatch: {name}')
        steps.append((name, observed, result))
    return tuple(steps), receipt['elf_sha256']


class ReplayPeer:
    def __init__(self, loop, port, stop, target, decoy):
        self.loop, self.port, self.stop = loop, port, stop
        self.target, self.decoy = target, decoy

    def run(self, fn, *args, timeout=8):
        async def bounded():
            return await asyncio.wait_for(fn(*args), timeout)
        future = asyncio.run_coroutine_threadsafe(bounded(), self.loop)
        try:
            return future.result(timeout=timeout + 1)
        finally:
            future.cancel()

    async def ready(self):
        while not self.target.subscriptions and not self.target.disconnections:
            await asyncio.sleep(0.02)
        verify_discovery(self.target)
        assert len(self.target.connections) == 1 and not self.decoy.connections

    async def expect_input(self, expected):
        while True:
            actual = b''.join(self.target.writes)
            if not expected.startswith(actual):
                raise AssertionError(f'FFE1 differs from UART input: expected {expected!r}, got {actual!r}')
            if actual == expected:
                return actual
            await asyncio.sleep(0.02)

    async def emit(self, payload):
        for start in range(0, len(payload), 19):
            chunk = payload[start:start + 19]
            self.target.record('ffe2-notify', hex=chunk.hex())
            await self.target.device.notify_subscriber(self.target.connections[0], self.target.tx, chunk)
            await asyncio.sleep(0.04)

    async def disconnect(self):
        await self.target.connections[0].disconnect()
        assert len(self.target.disconnections) == 1 and not self.decoy.connections


@contextmanager
def replay_peer(trace_path):
    """Own the localhost HCI socket and BLE loop until the emulator has stopped."""
    if version('bumble') != '0.0.236':
        raise RuntimeError('this fixture requires bumble==0.0.236')
    ready = Future()
    finished = Future()

    async def serve():
        with closing(socket.socket()) as listen, trace_path.open('x', encoding='utf-8') as trace:
            listen.bind(('127.0.0.1', 0))
            port = listen.getsockname()[1]
            transport = await open_tcp_server_transport_with_socket(listen)
            try:
                link = LocalLink()
                controller = VirtualController(trace, host_source=transport.source, host_sink=transport.sink,
                                               public_address=CENTRAL, link=link)
                controller.random_address = controller.public_address
                target = Peripheral(link, TARGET, trace)
                decoy = Peripheral(link, DECOY, trace)
                await asyncio.wait_for(target.start(), 2)
                await asyncio.wait_for(decoy.start(), 2)
                stop = asyncio.Event()
                ready.set_result(ReplayPeer(asyncio.get_running_loop(), port, stop, target, decoy))
                await stop.wait()
            finally:
                await asyncio.wait_for(transport.close(), 2)

    def owned_loop():
        try:
            asyncio.run(serve())
        except BaseException as exc:
            if not ready.done():
                ready.set_exception(exc)
            finished.set_exception(exc)
        else:
            finished.set_result(None)

    thread = Thread(name='isolated-dx32-hci', target=owned_loop, daemon=True)
    thread.start()
    peer = None
    try:
        peer = ready.result(8)
        yield peer
    finally:
        if peer is not None and not finished.done():
            peer.loop.call_soon_threadsafe(peer.stop.set)
        thread.join(timeout=8)
        if thread.is_alive():
            raise RuntimeError('DX32 HCI fixture did not release its owned thread')
        finished.result()
