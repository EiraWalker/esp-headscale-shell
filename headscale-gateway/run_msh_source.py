#!/usr/bin/env python3
"""Capture a real Blue Pill MSH byte sequence in Renode, without a network listener."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys


PROMPT = b'msh >'
HELP = b'RT-Thread shell commands:\r\n'
# Renode drives the release ELF's real USART1. These are UART bytes, not Telnet.
STEPS = (
    ('boot', b'', '0.250'),
    ('partial-edit', b'helpz\x08', '0.300'),
    ('submit', b'\r', '0.200'),
    ('watch', b'air watch\r', '0.350'),
    ('cancel', b'\x03', '0.250'),
    ('idle', b'', '5.200'),
    ('next-command', b'help\r', '0.200'),
)


def require(test, message):
    if not test:
        raise ValueError(message)


def paced_uart(data):
    for byte in data:
        yield f'sysbus.usart1 WriteChar 0x{byte:02x}'
        yield 'emulation RunFor "0.002"'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def load_fixture(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ValueError(f'cannot load Renode fixture: {path}')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def verify(out):
    rx = {name: (out / f'{name}.uart').read_bytes() for name, _, _ in STEPS}
    require(rx['boot'].endswith(PROMPT), 'boot did not reach the original MSH prompt')
    require(rx['partial-edit'] == b'helpz\x08 \x08', 'raw Backspace echo changed or Enter was injected')
    require(rx['submit'].startswith(b'\r\n' + HELP) and rx['submit'].endswith(PROMPT),
            'corrected help did not execute on the original MSH')
    require(rx['watch'].startswith(b'air watch\r\n') and b'\x1b[1;38;5;254mINDOOR ENVIRONMENT\x1b[0m' in rx['watch']
            and PROMPT not in rx['watch'], 'native ANSI dashboard or foreground watch behavior changed')
    require(rx['cancel'] == b'air: watch stopped\r\n' + PROMPT, 'Ctrl+C did not stop watch and restore the original prompt')
    require(not rx['idle'], 'watch continued output after cancellation')
    require(rx['next-command'] == b'help' + rx['submit'], 'subsequent help did not produce the same original reply')
    return {f'{name}.uart': sha(raw) for name, raw in rx.items()}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--blue-pill', type=Path, required=True, help='root of rtthread-f103-blue-pill')
    ap.add_argument('--out', type=Path, required=True, help='new evidence directory')
    ap.add_argument('--renode', type=Path, help='override the pinned Renode command')
    args = ap.parse_args()
    root = args.blue_pill.resolve()
    out = args.out.resolve()
    fixture = root / 'tests' / 'renode-air' / 'run.py'
    checks = fixture.with_name('acceptance.py')
    air = load_fixture('air_fixture', fixture)
    acceptance = load_fixture('air_checks', checks)
    base = air.base
    renode = args.renode.resolve() if args.renode else base.TOOL
    published = json.loads((root / 'air' / 'image-verification.json').read_text(encoding='utf-8'))
    elf = air.RELEASE
    elf_hash = base.digest(elf)
    require(elf_hash == published['artifacts']['elf']['sha256'], 'release ELF does not match its verification record')
    padding = air.flash_padding(elf)
    version = subprocess.check_output([str(renode), '--version'], text=True, timeout=15).splitlines()[0]
    require(version == base.VERSION, f'expected {base.VERSION}, got {version!r}')
    out.mkdir(parents=True, exist_ok=False)
    script = out / 'source.resc'
    lines = air.sc8.machine(elf, 'release') + air.fixture_commands('ready')
    inputs = {}
    for name, sent, settle in STEPS:
        raw_out = out / f'{name}.uart'
        raw_in = out / f'{name}.input.bin'
        raw_in.write_bytes(sent)
        inputs[raw_in.name] = sha(sent)
        lines.extend([base.capture_uart(raw_out), *paced_uart(sent), f'emulation RunFor "{settle}"',
                      base.close_uart(raw_out)])
    script.write_text('\n'.join(lines) + '\n', encoding='utf-8')
    command = [str(renode), '--console', '--plain', '--disable-gui', '--hide-analyzers',
               '--config', str(out / 'renode.config'), '-e', f'include {base.monitor_path(script)}; quit']
    with (out / 'monitor.log').open('wb') as log:
        subprocess.run(command, cwd=out, check=True, stdin=subprocess.DEVNULL, stdout=log,
                       stderr=subprocess.STDOUT, timeout=90)
    require(base.digest(elf) == elf_hash, 'release ELF changed during the run')
    acceptance.check_monitor(air.sc8, out, padding)
    output = verify(out)
    output.update({name: sha((out / name).read_bytes()) for name in ('source.resc', 'monitor.log')})
    (out / 'summary.json').write_text(json.dumps({'result': 'PASS', 'coverage': 'Renode USART1 only; no Bluetooth',
                                                 'renode': version, 'elf': str(elf), 'elf_sha256': elf_hash,
                                                 'input_sha256': inputs, 'output_sha256': output}, indent=2) + '\n',
                                      encoding='utf-8')
    print(f'MSH UART WIRE PASS: {len(STEPS)} captures, {out}')


if __name__ == '__main__':
    main()
