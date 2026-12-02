#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Verify the unmodified ESP32-S3 NimBLE central over Espressif esp-emu 1.3.0.

Install bumble==0.0.236 in an isolated Linux Python environment. This runner
uses loopback HCI, an in-memory BLE link, and disposable identities only.
It does not assert that TCP/2324 works or that a real DX32 can authenticate.

For optional read-only mailbox verification with --gdb and --msh-captures,
run inside an isolated network namespace with only loopback brought up.
The emulator's GDB stub otherwise listens on all interfaces.
"""
import argparse
import asyncio
from contextlib import closing
import hashlib
import importlib.util
from importlib.metadata import version
import json
import logging
from pathlib import Path
import re
import shlex
import socket
import sys
import traceback

from bumble import gatt, hci, smp
from bumble.controller import Controller
from bumble.device import Device
from bumble.gatt import Characteristic, Service
from bumble.link import LocalLink
from bumble.pairing import PairingConfig, PairingDelegate
from bumble.transport.tcp_server import open_tcp_server_transport_with_socket


CENTRAL = '02:00:00:00:00:42'
TARGET = '02:00:00:00:00:32'
DECOY = '02:00:00:00:00:33'
FATAL = re.compile(rb'assert failed|Guru Meditation|watchdog got triggered|PANIC:|Backtrace:', re.I)
BOARD_IO = "'dx32_bridge.c'::io"
BOARD_HOST = "'dx32_bridge.c'::host"
# esp-emulator v1.3.0 tools/bumble_test.py: controller housekeeping for
# NimBLE host sync. These do not implement privacy, encryption, or pairing.
PRIVACY = ('set_privacy_mode', 'clear_resolving_list',
           'add_device_to_resolving_list', 'remove_device_from_resolving_list')


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def event(log, kind, **fields):
    log.write(json.dumps({'event': kind, **fields}) + '\n')
    log.flush()


class VirtualController(Controller):
    def __init__(self, trace, **kwargs):
        self.trace = trace
        super().__init__('esp32-controller', **kwargs)

    def on_packet(self, packet):
        parsed = hci.HCI_Packet.from_bytes(packet)
        event(self.trace, 'h4', direction='guest->controller', hex=packet.hex(),
              packet=getattr(parsed, 'name', type(parsed).__name__))
        super().on_hci_packet(parsed)

    def send_hci_packet(self, packet):
        event(self.trace, 'h4', direction='controller->guest', hex=bytes(packet).hex(),
              packet=getattr(packet, 'name', type(packet).__name__))
        super().send_hci_packet(packet)

    def ack_privacy(self, command):
        event(self.trace, 'privacy-housekeeping-stub', packet=command.name)
        params = hci.HCI_GenericReturnParameters(data=b'\0')
        if isinstance(command, hci.HCI_SyncCommand):
            return params
        self.send_hci_packet(hci.HCI_Command_Complete_Event(
            num_hci_command_packets=1, command_opcode=command.op_code,
            return_parameters=params))
        return None


for stem in PRIVACY:
    name = f'on_hci_le_{stem}_command'
    if not hasattr(Controller, name):
        setattr(VirtualController, name, VirtualController.ack_privacy)


class RejectPairing(PairingDelegate):
    def __init__(self):
        super().__init__()
        self.requests = 0

    async def accept(self):
        self.requests += 1
        return False


class Peripheral:
    def __init__(self, link, address, trace):
        self.address = address
        self.trace = trace
        self.att = []
        self.smp = []
        self.connections = []
        self.disconnections = []
        self.subscriptions = []
        self.writes = []
        self.controller = Controller(address, public_address=address, link=link)
        self.device = Device.with_hci('DX32 fixture', hci.Address(address),
                                      self.controller, self.controller)
        self.pairing = RejectPairing()
        self.device.pairing_config_factory = lambda _: PairingConfig(
            delegate=self.pairing, sc=False, mitm=False, bonding=False)
        self.device.on('connection', self.connected)
        self.rx = Characteristic('FFE1', Characteristic.Properties.WRITE,
                                 Characteristic.Permissions.WRITEABLE)
        self.tx = Characteristic('FFE2', Characteristic.Properties.NOTIFY,
                                 Characteristic.Permissions.READABLE)
        self.tx.on('subscription', self.subscribed)
        self.rx.on('write', self.written)
        self.service = Service('FFE0', [self.rx, self.tx])
        self.device.add_service(self.service)
        self.cccd = next(d.handle for d in self.device.gatt_server.attributes
                         if self.tx.handle < d.handle <= self.service.end_group_handle
                         and d.type == gatt.GATT_CLIENT_CHARACTERISTIC_CONFIGURATION_DESCRIPTOR)
        # Observe inbound ATT/SMP at their two real dispatch boundaries. Let
        # Bumble handle all packets; the recorder never fabricates a response.
        server = self.device.gatt_server
        orig_gatt = server.on_gatt_pdu
        orig_smp = self.device.smp_manager.on_smp_pdu

        def observe_gatt(bearer, pdu):
            wire = bytes(pdu)
            self.att.append(wire)
            self.record('att-rx', hex=wire.hex())
            orig_gatt(bearer, pdu)

        def security(connection, pdu):
            self.smp.append(pdu)
            self.record('smp-rx', hex=pdu.hex())
            orig_smp(connection, pdu)

        server.on_gatt_pdu = observe_gatt
        self.device.smp_manager.on_smp_pdu = security
        self.record('gatt-handles', service_start=self.service.handle,
                    service_end=self.service.end_group_handle,
                    ffe1=self.rx.handle, ffe2=self.tx.handle, cccd=self.cccd)

    def record(self, kind, **fields):
        event(self.trace, kind, address=self.address, **fields)

    async def start(self):
        await self.device.power_on()
        # LocalLink uses this address for the LE ACL source. Align it with
        # the public advertising and connection address (upstream pattern).
        self.controller.random_address = self.controller.public_address
        await self.device.start_advertising(own_address_type=hci.OwnAddressType.PUBLIC,
                                            advertising_interval_min=20,
                                            advertising_interval_max=20,
                                            advertising_data=bytes.fromhex('0201060303e0ff'))
        self.record('advertising')

    def connected(self, connection):
        self.connections.append(connection)
        self.record('connection', peer=str(connection.peer_address), address_type=int(connection.peer_address.address_type),
                    handle=connection.handle)
        connection.on('disconnection', self.disconnected)

    def disconnected(self, reason):
        self.disconnections.append(reason)
        self.record('disconnection', reason=reason)

    def subscribed(self, bearer, notify, indicate):
        self.subscriptions.append((bearer, notify, indicate))
        self.record('subscription', notify=notify, indicate=indicate,
                    encrypted=bool(bearer.encryption))

    def written(self, _connection, value):
        self.writes.append(value)
        self.record('ffe1-write', hex=value.hex())


async def wait_for(emu, serial, predicate, description, timeout=15):
    end = asyncio.get_running_loop().time() + timeout
    while True:
        output = serial.read_bytes()
        require(emu.returncode is None, f'emulator exited ({emu.returncode}): {serial}')
        require(not FATAL.search(output), f'firmware panic: {serial}')
        if predicate(output):
            return output
        require(asyncio.get_running_loop().time() < end, f'timed out waiting for {description}')
        await asyncio.sleep(0.03)


def verify_discovery(peer):
    # ATT: Find By Type Value(2800, FFE0), Read By Type(2803), Find
    # Information(FFE2 descriptors), then Write Request(CCCD, 0x0001).
    def handle(number):
        return number.to_bytes(2, 'little')

    packets = (
        b'\x06\x01\x00\xff\xff\x00\x28\xe0\xff',
        b'\x08' + handle(peer.service.handle) + handle(peer.service.end_group_handle) + b'\x03\x28',
        b'\x04' + handle(peer.tx.handle + 1) + handle(peer.service.end_group_handle),
        b'\x12' + handle(peer.cccd) + b'\x01\x00',
    )
    pos = 0
    for packet in packets:
        require(packet in peer.att[pos:], f'missing ordered ATT request {packet.hex()}')
        pos = peer.att.index(packet, pos) + 1
    require(len(peer.subscriptions) == 1 and peer.subscriptions[0][1:] == (True, False),
            'FFE2 was not subscribed for notifications exactly once')
    require(not peer.subscriptions[0][0].encryption and not peer.smp, 'opt-in did not run on an unsecured link')


async def observe_mailbox(paths, port, out, phase, *, ready, payload=b'', handles=None):
    log_path = out / f'gdb-{phase}.log'
    dump_name = f'mailbox-{phase}.bin'
    command = [str(paths['gdb']), '-nx', '-q', '-batch', '-iex', 'set auto-load off', str(paths['elf']),
               '-ex', f'target remote 127.0.0.1:{port}',
               '-ex', (f'printf "DX32_MAILBOX %u %u %u %u\\n", '
                       f'{BOARD_IO}.active, {BOARD_IO}.ready, {BOARD_IO}.rx_head, {BOARD_IO}.rx_len'),
               '-ex', (f'printf "DX32_HANDLES %u %u %u\\n", '
                       f'{BOARD_HOST}.module_rx, {BOARD_HOST}.module_tx, {BOARD_HOST}.cccd'),
               '-ex', f'dump binary memory {dump_name} &{BOARD_IO}.rx[0] (&{BOARD_IO}.rx[0])+sizeof({BOARD_IO}.rx)',
               '-ex', 'detach']
    with log_path.open('wb') as log:
        debugger = await asyncio.create_subprocess_exec(*command, cwd=out, stdin=asyncio.subprocess.DEVNULL,
                                                        stdout=log, stderr=asyncio.subprocess.STDOUT)
        try:
            await asyncio.wait_for(debugger.wait(), 6)
        finally:
            if debugger.returncode is None:
                debugger.kill()
                await debugger.wait()
    output = log_path.read_bytes()
    match = re.search(rb'^DX32_MAILBOX (\d+) (\d+) (\d+) (\d+)\r?$', output, re.M)
    if debugger.returncode != 0 or match is None or b'detached' not in output:
        raise RuntimeError(f'read-only firmware observation failed: {log_path}')
    active, observed_ready, head, count = map(int, match.groups())
    require((active, observed_ready, head, count) == (ready, ready, 0, len(payload)),
            f'unexpected production RX mailbox state: {log_path}')
    mailbox = (out / dump_name).read_bytes()
    require(mailbox[:count] == payload, f'production RX mailbox differs from the original capture: {log_path}')
    result = {'ready': bool(observed_ready), 'rx_len': count,
              'received_sha256': hashlib.sha256(mailbox[:count]).hexdigest()}
    if handles is not None:
        match = re.search(rb'^DX32_HANDLES (\d+) (\d+) (\d+)\r?$', output, re.M)
        if match is None or tuple(map(int, match.groups())) != handles:
            raise RuntimeError(f'production characteristic selection differs from peer handles: {log_path}')
        result['handles'] = dict(zip(('ffe1', 'ffe2', 'cccd'), handles))
    return result


async def verify_notification_replay(paths, gdb_port, out, emu, serial, target, replay):
    results = {}
    await asyncio.sleep(0.2)  # Let the real host process the CCCD Write Response.
    results['subscribed'] = await observe_mailbox(paths, gdb_port, out, 'subscribed', ready=True,
                                                 handles=(target.rx.handle, target.tx.handle, target.cccd))
    connection = target.connections[0]
    for index in range(0, len(replay), 19):
        fragment = replay[index:index + 19]
        target.record('ffe2-notify', hex=fragment.hex())
        await target.device.notify_subscriber(connection, target.tx, fragment)
        await asyncio.sleep(0.07)
    await asyncio.sleep(0.2)
    results['replayed'] = await observe_mailbox(paths, gdb_port, out, 'replayed', ready=True, payload=replay)
    await asyncio.wait_for(connection.disconnect(), 5)
    await wait_for(emu, serial, lambda _: len(target.disconnections) == 1, 'synthetic peripheral disconnect')
    await asyncio.sleep(0.2)
    results['disconnected'] = await observe_mailbox(paths, gdb_port, out, 'disconnected', ready=False)
    return results


async def run_case(args, mode, paths, provision, replay):
    out = args.out / mode
    out.mkdir()
    serial = out / 'console.log'
    config = out / 'esp-emu.json'
    config.write_text('{"autoupdate":false}\n', encoding='ascii')
    with closing(socket.socket()) as listen, (out / 'trace.jsonl').open('w', encoding='utf-8') as trace:
        listen.bind(('127.0.0.1', 0))
        port = listen.getsockname()[1]
        transport = await open_tcp_server_transport_with_socket(listen)
        emu = None
        gdb_port = None
        observations = {}
        try:
            link = LocalLink()
            controller = VirtualController(trace, host_source=transport.source,
                                           host_sink=transport.sink, public_address=CENTRAL, link=link)
            controller.random_address = controller.public_address
            first = Peripheral(link, TARGET, trace)
            second = Peripheral(link, DECOY, trace)
            await asyncio.wait_for(first.start(), 5)
            await asyncio.wait_for(second.start(), 5)
            # Change the USB-selected address between runs, not the advertiser order.
            target, decoy = (first, second) if mode == 'default-secure' else (second, first)
            command = [str(paths['emu']), '--chip', 'esp32s3', '--firmware', str(paths['image']),
                       '--elf', str(paths['elf']), '--console', 'auto', '--net', 'user,restrict=yes,net=10.77.30.0/24',
                       '--config', str(config), '--ble-hci', f'tcp:127.0.0.1:{port}']
            if 'gdb' in paths:
                with socket.socket() as reserve:
                    reserve.bind(('127.0.0.1', 0))
                    gdb_port = reserve.getsockname()[1]
                command.extend(('--gdb', str(gdb_port)))
            (out / 'argv.txt').write_text(shlex.join(command) + '\n', encoding='utf-8')
            with serial.open('wb') as log, (out / 'emulator.log').open('wb') as diag:
                emu = await asyncio.create_subprocess_exec(*command, stdin=asyncio.subprocess.PIPE,
                                                           stdout=log, stderr=diag)
                if emu.stdin is None:
                    raise RuntimeError('no emulated USB stdin')
                await wait_for(emu, serial, lambda b: b'zephyr> ' in b, 'USB console prompt', 30)
                emu.stdin.write(b'board msh\n')
                await emu.stdin.drain()
                await wait_for(emu, serial, lambda b: b'MSH READY' in b, 'USB MSH frame prompt')
                frame = provision.msh_frame(target.address, 'public', mode == 'unsecured-opt-in').hex().encode()
                wire = frame + b'\n'
                for index in range(0, len(wire), 16):
                    emu.stdin.write(wire[index:index + 16])
                    await emu.stdin.drain()
                    await asyncio.sleep(0.12)
                await wait_for(emu, serial, lambda b: b'MSH accepted; waiting for BLE' in b, 'USB arm acceptance')
                await wait_for(emu, serial, lambda _: bool(target.connections), 'connection to the selected public address')
                require(str(target.connections[0].peer_address) == f'{CENTRAL}/P', 'unexpected central address')
                if mode == 'default-secure':
                    await wait_for(emu, serial, lambda _: bool(target.disconnections), 'disconnect after failed SMP')
                    require(any(p[0] == smp.CommandCode.PAIRING_REQUEST for p in target.smp), 'central did not initiate SMP')
                    require(target.pairing.requests == 1, 'peripheral did not reject exactly one pairing request')
                    require(not target.att and not target.subscriptions, 'unpaired link reached ATT discovery or subscription')
                    if gdb_port is not None:
                        await asyncio.sleep(0.2)
                        observations['rejected'] = await observe_mailbox(paths, gdb_port, out, 'rejected', ready=False)
                else:
                    await wait_for(emu, serial, lambda _: bool(target.subscriptions or target.disconnections), 'FFE2 CCCD write')
                    verify_discovery(target)
                    if gdb_port is not None:
                        observations.update(await verify_notification_replay(paths, gdb_port, out, emu, serial, target, replay))
                require(len(target.connections) == 1 and not decoy.connections, 'arm did not select exactly one intended peer')
                require(not target.writes, 'unsolicited FFE1 data without a TCP client')
                require(not FATAL.search(serial.read_bytes()) and not FATAL.search((out / 'emulator.log').read_bytes()),
                        'firmware panic')
                require(frame not in serial.read_bytes(), 'USB frame was echoed')
                require(emu.returncode is None, f'emulator exited before teardown ({emu.returncode})')
        finally:
            if emu is not None:
                if emu.returncode is None:
                    emu.terminate()
                    try:
                        await asyncio.wait_for(emu.wait(), 5)
                    except TimeoutError:
                        emu.kill()
                        await asyncio.wait_for(emu.wait(), 5)
                event(trace, 'emulator-reaped', returncode=emu.returncode, pid=emu.pid)
            transport.server.close()
            await transport.server.wait_closed()
        if emu is None or emu.returncode != 0:
            raise RuntimeError('emulator did not shut down cleanly; see trace.jsonl')
        event(trace, 'case-pass', mode=mode)
        return {'att_rx': len(target.att), 'smp_rx': len(target.smp), 'selected_address': target.address,
                'decoy_connections': len(decoy.connections), 'target_connections': len(target.connections),
                'subscriptions': len(target.subscriptions), 'ffe1_writes': len(target.writes),
                'mailbox_observations': observations}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('emu', 'image', 'elf', 'out'):
        parser.add_argument(f'--{name}', required=True, type=Path)
    parser.add_argument('--gdb', type=Path, help='matching Xtensa GDB, read-only in an isolated loopback namespace')
    parser.add_argument('--msh-captures', type=Path, help='original Renode USART1 capture directory')
    args = parser.parse_args()
    if bool(args.gdb) != bool(args.msh_captures):
        parser.error('--gdb and --msh-captures must be supplied together')
    if args.gdb and [name for _, name in socket.if_nameindex()] != ['lo']:
        parser.error('--gdb requires an isolated network namespace with only the loopback interface')
    logging.basicConfig(level=logging.WARNING)
    paths = {name: getattr(args, name).resolve(strict=True) for name in ('emu', 'image', 'elf')}
    replay = b''
    if args.gdb:
        paths['gdb'] = args.gdb.resolve(strict=True)
        paths['replay'] = (args.msh_captures / 'boot.uart').resolve(strict=True)
        receipt = json.loads((args.msh_captures / 'summary.json').read_text(encoding='utf-8'))
        replay = paths['replay'].read_bytes()
        require(0 < len(replay) < 512 and receipt['result'] == 'PASS' and
                receipt['output_sha256']['boot.uart'] == hashlib.sha256(replay).hexdigest(),
                'wanted unchanged boot.uart from a passing Renode USART1 capture')
    before = {name: digest(path) for name, path in paths.items()}
    entry = Path(__file__).resolve().parents[1] / 'provision-board.py'
    spec = importlib.util.spec_from_file_location('provision_fixture', entry)
    if spec is None or spec.loader is None:
        raise RuntimeError(f'cannot load provisioning helper {entry}')
    provision = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(provision)
    args.out = args.out.resolve()
    args.out.mkdir(parents=True, exist_ok=False)
    report = {'result': 'FAIL', 'input_sha256': before, 'bumble': version('bumble'),
              'runner_sha256': digest(Path(__file__)), 'provision_sha256': digest(entry), 'cases': {},
              'coverage': 'emulated BLE/GATT only; no physical radio, Headscale or TCP/2324'}
    if args.gdb:
        report['network_namespace'] = str(Path('/proc/self/ns/net').readlink())
        report['network_interfaces'] = [name for _, name in socket.if_nameindex()]
    try:
        for mode in ('default-secure', 'unsecured-opt-in'):
            try:
                counts = asyncio.run(run_case(args, mode, paths, provision, replay))
                report['cases'][mode] = {'result': 'PASS', **counts}
            except Exception as exc:
                report['cases'][mode] = {'result': 'FAIL', 'error': str(exc)}
                traceback.print_exc()
        report['inputs_unchanged'] = before == {name: digest(path) for name, path in paths.items()}
        if report['inputs_unchanged'] and all(case['result'] == 'PASS' for case in report['cases'].values()):
            report['result'] = 'PASS'
    finally:
        (args.out / 'summary.json').write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(f"ESP32-S3 DX32 emulated BLE {report['result']}: {args.out}", file=sys.stderr)
    return 0 if report['result'] == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
