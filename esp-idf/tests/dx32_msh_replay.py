# SPDX-License-Identifier: Apache-2.0
"""Virtual DX32 GATT peripheral used with captured or live Blue Pill UART."""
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
from run_esp_emu_dx32 import (CENTRAL, DECOY, TARGET, USB_PASSKEY, PasskeyKeyboard, Peripheral,
                            VirtualController, console_capture, verify_authenticated_pairing, verify_discovery)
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
    passkey_marker = USB_PASSKEY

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
        assert len(self.target.connections) == 1 and not self.decoy.connections
        verify_discovery(self.target, encrypted=self.secure)
        return verify_authenticated_pairing(self.target) if self.secure else None

    @property
    def secure(self):
        return isinstance(self.target.pairing, PasskeyKeyboard)

    async def enter_passkey(self, passkey):
        keyboard = self.target.pairing
        assert isinstance(keyboard, PasskeyKeyboard)
        while not keyboard.requests and not self.target.disconnections:
            await asyncio.sleep(0.02)
        assert not self.target.disconnections and keyboard.requests == 1
        assert not self.target.att and not self.target.subscriptions and not self.target.paired
        keyboard.input.set_result(passkey)
        proof = await self.ready()
        assert keyboard.requests == 1 and proof is not None
        return proof

    async def expect_input(self, expected):
        while True:
            assert all(encrypted == self.secure for _, encrypted in self.target.writes)
            actual = b''.join(payload for payload, _ in self.target.writes)
            if not expected.startswith(actual):
                raise AssertionError(f'FFE1 differs from UART input: expected {expected!r}, got {actual!r}')
            if actual == expected:
                return actual
            await asyncio.sleep(0.02)

    async def emit(self, payload):
        for start in range(0, len(payload), 19):
            chunk = payload[start:start + 19]
            connection = self.target.connections[0]
            encrypted = bool(connection.encryption)
            assert encrypted == self.secure
            self.target.record('ffe2-notify', hex=chunk.hex(), encrypted=encrypted)
            await self.target.device.notify_subscriber(connection, self.target.tx, chunk)
            await asyncio.sleep(0.04)

    async def disconnect(self):
        await self.target.connections[0].disconnect()
        await self.wait_for_disconnect()

    async def wait_for_disconnect(self):
        while not self.target.disconnections:
            await asyncio.sleep(0.02)
        assert len(self.target.disconnections) == 1 and not self.decoy.connections

    async def advertise_again(self):
        peer = self.target
        assert len(peer.connections) == len(peer.disconnections) == 1
        # Reset only this fixture's per-link assertions. Keep the HCI/ATT
        # evidence continuous and reuse the same peripheral and BLE address.
        for records in (peer.connections, peer.disconnections, peer.att,
                        peer.smp, peer.subscriptions, peer.writes, peer.paired, peer.pairing_failures):
            records.clear()
        if isinstance(peer.pairing, PasskeyKeyboard):
            peer.pairing.reset()
        await peer.advertise()


@contextmanager
def replay_peer(trace_path, *, secure=False):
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
                target = Peripheral(link, TARGET, trace, passkey=secure)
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
