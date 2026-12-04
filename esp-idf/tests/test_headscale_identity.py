#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Exercise Headscale credentials and saved identity through virtual USB and HTTPS."""
from argparse import ArgumentParser
from contextlib import ExitStack
import json
import os
from pathlib import Path
import re
import shutil
import subprocess as sp
import time

import run_esp_emu_headscale as lab


ADDRESS = re.compile(rb'BOARD TAILNET address ([\d.]+)\r?\n')
STATUS = re.compile(rb'Headscale: [^\r\n]+\r?\n')
QUEUED = b'Network request queued'
AUTHKEY = b'headscale authkey'
MISSING = b'no enrolled identity for this server; set a PreAuthKey with headscale authkey'
REJECTED = b'saved identity rejected; set a PreAuthKey with headscale authkey'
EXPIRED = b'node key expired; set a PreAuthKey with headscale authkey'
OTHER_SERVER = lab.LOGIN + ':444'
EQUIVALENT_SERVER = 'https://ZEPHYR-HEADSCALE.TEST:443'


def state(proc, serial, expected):
    def check():
        out = lab.native_command(proc, serial, b'headscale status', STATUS)
        return expected in out
    lab.wait_for(expected.decode(), check, seconds=16)


def wifi(proc, serial):
    lab.marker(proc, serial, b'esp-idf> ')
    lab.native_command(proc, serial, f'wifi connect "{lab.SSID}"'.encode(), b'Wi-Fi password (hidden')
    lab.native_command(proc, serial, lab.PASSWORD.encode(), QUEUED)
    lab.native_sta(proc, serial, lab.GUEST.encode())


def set_server(proc, serial, server=lab.LOGIN):
    lab.native_command(proc, serial, f'headscale login-server {server}'.encode(), QUEUED)
    return serial.stat().st_size


def ready(proc, serial, offset):
    out = lab.marker(proc, serial, ADDRESS, timeout=65, after=offset)
    match = ADDRESS.search(out)
    assert match is not None
    return match[1].decode()


def keyless_refused(proc, serial, server, capture):
    with ExitStack() as observation:
        lab.observe_tap(observation, capture)
        lab.native_command(proc, serial, b'headscale up', QUEUED)
        state(proc, serial, MISSING)
        time.sleep(3)
        state(proc, serial, b'requested=down; server=' + server.encode() + b'; auth key=not set')
    assert not any(flow['flow'][0:2] == ['guest->host', '6'] and flow['flow'][-1] in (443, 444)
                   for flow in json.loads(capture.read_text())), 'keyless refusal attempted a controller connection'


def down(proc, serial):
    lab.native_command(proc, serial, b'headscale down', QUEUED)
    state(proc, serial, b'Headscale: down;')


def main():
    ap = ArgumentParser(description=__doc__)
    for name in ('headscale', 'emu', 'image', 'elf', 'ca', 'server-cert', 'server-key', 'out'):
        ap.add_argument('--' + name, type=Path, required=True)
    ap.add_argument('--parent-netns', required=True)
    args = ap.parse_args()
    if not __debug__:
        ap.error('enabled assertions are required')
    lab.namespace_check(args.parent_netns, tap=True)
    os.umask(0o077)
    out = args.out.resolve()
    out.mkdir(exist_ok=False)
    db = out / 'db'
    db.mkdir()
    inputs = {'image': args.image, 'elf': args.elf, 'headscale': args.headscale, 'emulator': args.emu,
              'identity_runner': Path(__file__), 'lab_runner': Path(lab.__file__)}
    digests = {name: lab.digest(path) for name, path in inputs.items()}
    cfg = lab.write_config(db, args.server_cert.resolve(), args.server_key.resolve(), lab.GATEWAY)
    prefix = [str(args.headscale.resolve()), '-c', str(cfg)]
    env = {key: value for key, value in os.environ.items()
           if not key.upper().endswith('_PROXY') and not key.startswith(('HEADSCALE_', 'TS_'))}
    env.update(XDG_CACHE_HOME=str(out / 'cache'), XDG_STATE_HOME=str(out / 'state'))

    def hs(*cmd):
        result = sp.run(prefix + list(cmd), capture_output=True, env=env, timeout=15)
        if result.returncode:
            raise RuntimeError(f'Headscale {cmd[0]} failed with exit {result.returncode}')
        return json.loads(result.stdout) if '-o' in cmd else None

    def nodes():
        return hs('nodes', 'list', '-o', 'json') or []

    image = out / 'flash.bin'
    shutil.copyfile(args.image, image)
    emu_cfg = out / 'emu.json'
    emu_cfg.write_text('{"autoupdate": false}\n')
    argv = [str(args.emu), '--chip', 'esp32s3', '--firmware', str(image), '--elf', str(args.elf.resolve()),
            '--console', 'auto', '--config', str(emu_cfg), '--net', f'tap,ifname=tap0,net={lab.SUBNET}',
            '--wifi-ssid', lab.SSID, '--wifi-auth', 'wpa2-psk', '--wifi-password', lab.PASSWORD,
            '--save-state', '--exit-on', 'PONG identity-test-exit']
    counts = {}
    with ExitStack() as stack:
        lab.udp_fixture(stack, '8.8.8.8', 53, lab.respond_dns, counts)
        lab.udp_fixture(stack, lab.GATEWAY, 123, lab.respond_ntp, counts)
        hs('configtest')
        controller = stack.enter_context(lab.owned(prefix + ['serve'], out / 'controller.log', env=env))
        assert lab.wait_for('trusted HTTPS controller', lambda: lab.secure_ready(controller, args.ca, lab.GATEWAY))
        hs('users', 'create', 'identity-lab')
        users = hs('users', 'list', '-o', 'json')
        assert users is not None and len(users) == 1
        tokens = []

        def key(proc, serial, *, invalid=False):
            if invalid:
                token = b'fixture-invalid-preauth-key'
            else:
                created = hs('preauthkeys', 'create', '--user', str(users[0]['id']), '-o', 'json')
                assert created is not None
                token = created['key'].encode()
            tokens.append(token)
            lab.native_command(proc, serial, AUTHKEY, b'Headscale PreAuthKey (hidden)')
            lab.native_command(proc, serial, token, QUEUED)

        def stop(proc):
            lab.feed(proc, b'board ping identity-test-exit\n')
            assert proc.wait(timeout=10) == 0

        first = out / 'usb-first.log'
        with lab.owned(argv, first, stdin=sp.PIPE, env=env) as proc:
            wifi(proc, first)
            lab.wait_for('guest SNTP response', lambda: counts[123])
            refused = lab.native_command(proc, first, AUTHKEY, b'Set headscale login-server before headscale authkey')
            assert b'PreAuthKey (hidden)' not in refused
            set_server(proc, first)
            keyless_refused(proc, first, lab.LOGIN, out / 'fresh-keyless-flows.json')
            assert not nodes(), 'fresh keyless up unexpectedly enrolled'

            key(proc, first)
            state(proc, first, b'auth key=set')
            set_server(proc, first, OTHER_SERVER)
            keyless_refused(proc, first, OTHER_SERVER, out / 'changed-authority-flows.json')
            set_server(proc, first)
            state(proc, first, b'auth key=not set')
            key(proc, first, invalid=True)
            lab.native_command(proc, first, b'headscale up', QUEUED)
            state(proc, first, b'registration rejected; set a new PreAuthKey with headscale authkey')
            keyless_refused(proc, first, lab.LOGIN, out / 'unenrolled-keys-flows.json')
            assert not nodes(), 'refused key unexpectedly enrolled'

            key(proc, first)
            offset = set_server(proc, first, EQUIVALENT_SERVER)
            state(proc, first, b'server=' + lab.LOGIN.encode() + b'; auth key=set')
            lab.native_command(proc, first, b'headscale up', QUEUED)
            address = ready(proc, first, offset)
            before = nodes()
            assert len(before) == 1 and address in before[0]['ip_addresses']
            state(proc, first, b'auth key=not set')
            down(proc, first)
            offset = first.stat().st_size
            lab.native_command(proc, first, b'headscale up', QUEUED)
            assert ready(proc, first, offset) == address
            assert [node['id'] for node in nodes()] == [before[0]['id']]
            stop(proc)
        assert lab.digest(image) != digests['image'], 'emulator failed to save flash'
        controller.terminate()
        controller.wait(timeout=10)
        reopened = out / 'usb-reopened.log'
        with lab.owned(argv, reopened, stdin=sp.PIPE, env=env) as proc:
            wifi(proc, reopened)
            set_server(proc, reopened, OTHER_SERVER)
            keyless_refused(proc, reopened, OTHER_SERVER, out / 'wrong-saved-authority-flows.json')
            offset = set_server(proc, reopened, EQUIVALENT_SERVER)
            lab.native_command(proc, reopened, b'headscale up', QUEUED)
            state(proc, reopened, b'Headscale: reconnecting to server; requested=up')
            controller = stack.enter_context(lab.owned(prefix + ['serve'], out / 'controller-restart.log', env=env))
            assert lab.wait_for('restarted TLS controller', lambda: lab.secure_ready(controller, args.ca, lab.GATEWAY))
            assert ready(proc, reopened, offset) == address
            assert [node['id'] for node in nodes()] == [before[0]['id']]

            # Expire a node only while the guest is down, to test the subsequent
            # keyless RegisterResponse rather than the streaming map path.
            down(proc, reopened)
            hs('nodes', 'expire', '--identifier', str(before[0]['id']), '--force')
            lab.native_command(proc, reopened, b'headscale up', QUEUED)
            state(proc, reopened, EXPIRED)
            keyless_refused(proc, reopened, lab.LOGIN, out / 'expired-identity-flows.json')

            key(proc, reopened)
            offset = reopened.stat().st_size
            lab.native_command(proc, reopened, b'headscale up', QUEUED)
            refreshed = ready(proc, reopened, offset)
            after = nodes()
            assert len(after) == 1 and refreshed in after[0]['ip_addresses']
            down(proc, reopened)
            hs('nodes', 'delete', '--identifier', str(after[0]['id']), '--force')
            assert not nodes()
            lab.native_command(proc, reopened, b'headscale up', QUEUED)
            state(proc, reopened, REJECTED)
            keyless_refused(proc, reopened, lab.LOGIN, out / 'rejected-identity-flows.json')
            stop(proc)
        for serial in (first, reopened):
            transcript = serial.read_bytes()
            assert all(token not in transcript for token in tokens)
            assert lab.PASSWORD.encode() not in transcript
    assert digests == {name: lab.digest(path) for name, path in inputs.items()}, 'immutable test input changed'
    coverage = ['fresh/unregistered keyless refusal without controller TCP',
                'no hidden key prompt without an authority; authority changes discard staged keys',
                'keyed enrollment and normalized same-authority key retention',
                'keyless same-node re-entry and emulator restart',
                'controller transport loss and recovery without a key',
                'expired/deleted node rejection, marker invalidation, and keyed recovery']
    (out / 'summary.json').write_text(json.dumps({'result': 'PASS', 'input_sha256': digests,
                                                 'coverage': coverage}, indent=2) + '\n', encoding='utf-8')
    print('PASS: controller-bound enrollment, same-node keyless reconnect, and expiry/rejection handling')


if __name__ == '__main__':
    main()
