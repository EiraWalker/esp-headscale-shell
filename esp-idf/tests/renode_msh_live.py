# SPDX-License-Identifier: Apache-2.0
"""Advance the real Blue Pill USART1 over an owned Renode stdin pipe, without a listener."""
from contextlib import contextmanager
import json
from pathlib import Path
import re
import subprocess as sp
import time

from run_msh_source import load_fixture

# Renode's embedded IronPython receives only bounded hex and virtual milliseconds.
# This is not a monitor exposed on a socket and cannot execute caller text.
PIPE = r'''
import re
import System

reader = System.IO.StreamReader(System.Console.OpenStandardInput())

def announce(line):
    System.Console.WriteLine(line)
    System.Console.Out.Flush()

announce("MSH_PIPE_READY")
for seq in range(32):
    raw = reader.ReadLine()
    if raw is None or raw == 'quit':
        break
    m = re.match(r'^(\d{1,4}) (-|[0-9a-f]{2,128})$', raw)
    if m is None or int(m.group(1)) > 6000 or (m.group(2) != '-' and len(m.group(2)) % 2):
        raise ValueError('bad MSH pipe frame')
    name = OUT + '/%02d.uart' % seq
    path = '@' + name.replace(' ', '\\ ')
    monitor.Parse('sysbus.usart1 CreateFileBackend ' + path + ' true')
    data = m.group(2)
    if data != '-':
        for at in range(0, len(data), 2):
            monitor.Parse('sysbus.usart1 WriteChar 0x' + data[at:at + 2])
            monitor.Parse('emulation RunFor "0.002"')
    monitor.Parse('emulation RunFor "%.3f"' % (int(m.group(1)) / 1000.0))
    monitor.Parse('sysbus.usart1 CloseFileBackend ' + path)
    announce('MSH_PIPE_DONE %d' % seq)
announce('MSH_PIPE_STOP')
'''


def renode_path(path, windows):
    path = path.resolve()
    if windows:
        text = sp.check_output(['wslpath', '-m', str(path)], text=True, timeout=5).strip()
        if not re.match(r'^[A-Za-z]:/', text):
            raise ValueError('Windows Renode inputs must be on a mounted drive')
    else:
        text = path.as_posix()
    if any(c in text for c in '\r\n;"@\\'):
        raise ValueError('unsafe Renode path')
    return text


class UartPipe:
    def __init__(self, child, out, inputs):
        self.child = child
        self.out = out
        self.log = out / 'monitor.log'
        self.inputs = inputs
        self.count = 0

    def wait(self, marker):
        deadline = time.monotonic() + 14
        while time.monotonic() < deadline:
            text = self.log.read_bytes()
            if marker in text.splitlines():
                return
            if self.child.poll() is not None:
                raise RuntimeError(f'Renode exited before {marker!r}, see {self.log}')
            time.sleep(0.02)
        raise TimeoutError(f'Renode did not report {marker!r}, see {self.log}')

    def write(self, data):
        assert self.child.stdin is not None
        self.child.stdin.write(data)
        self.child.stdin.flush()

    def cycle(self, data, milliseconds):
        assert self.count < 32 and len(data) <= 64 and 0 <= milliseconds <= 6000
        frame = f'{milliseconds} {data.hex() or "-"}\n'.encode('ascii')
        self.write(frame)
        self.wait(f'MSH_PIPE_DONE {self.count}'.encode('ascii'))
        name = f'{self.count:02d}'
        (self.out / (name + '.input.bin')).write_bytes(data)
        output = (self.out / (name + '.uart')).read_bytes()
        self.count += 1
        return output


@contextmanager
def live_uart(blue_pill, executable, out, expected_elf):
    exe = executable.resolve(strict=True)
    windows = exe.suffix.lower() == '.exe'
    native = lambda path: renode_path(path, windows)
    mon = lambda path: '@' + native(path).replace(' ', r'\ ')
    air_path = blue_pill / 'tests/renode-air/run.py'
    air = load_fixture('air_fixture', air_path)
    checks = load_fixture('air_checks', air_path.with_name('acceptance.py'))
    base = air.base
    published = json.loads((blue_pill / 'air/image-verification.json').read_text(encoding='utf-8'))
    elf = air.RELEASE
    elf_sha = base.digest(elf)
    if elf_sha != expected_elf or elf_sha != published['artifacts']['elf']['sha256']:
        raise ValueError('live Blue Pill ELF differs from the published UART fixture')
    padding = air.flash_padding(elf)
    version = sp.check_output([str(exe), '--version'], text=True, timeout=10).splitlines()[0]
    if version != base.VERSION:
        raise ValueError(f'expected {base.VERSION}, got {version}')
    sources = (exe, elf, Path(__file__), air_path, air_path.with_name('acceptance.py'),
               air.SC8_RUNNER, air.sc8.REPL, *air.sc8.MODELS, *air.base.MODELS)
    sources = tuple(p if isinstance(p, Path) else air.sc8.OLD / p for p in sources)
    sources = (*sources, air.sc8.OLD / 'run_tests.py')
    inputs = {p: base.digest(p) for p in sources}
    out.mkdir()
    pipe = out / 'uart-pipe.py'
    pipe.write_text('OUT = ' + repr(native(out)) + '\n' + PIPE, encoding='ascii')
    original = base.monitor_path
    try:
        base.monitor_path = mon
        start = air.sc8.machine(elf, 'release') + air.fixture_commands('ready')
    finally:
        base.monitor_path = original
    script = out / 'start.resc'
    script.write_text('\n'.join([*start, 'include ' + mon(pipe)]) + '\n', encoding='utf-8')
    argv = [str(exe), '--disable-gui', '--hide-analyzers', '--plain', '--config', native(out / 'renode.config'),
            '-e', 'include ' + mon(script) + '; quit']
    # The Windows process only receives inherited pipes and file paths; it
    # exposes no monitor, Robot, UART or other host socket.
    with (out / 'monitor.log').open('xb') as log, sp.Popen(argv, stdin=sp.PIPE, stdout=log, stderr=sp.STDOUT) as child:
        uart = UartPipe(child, out, inputs)
        try:
            uart.wait(b'MSH_PIPE_READY')
            yield uart
            uart.write(b'quit\n')
            if child.wait(timeout=10) or b'MSH_PIPE_STOP' not in uart.log.read_bytes().splitlines():
                raise RuntimeError('Renode did not stop cleanly')
            checks.check_monitor(air.sc8, out, padding)
            if inputs != {p: base.digest(p) for p in inputs}:
                raise RuntimeError('live Renode inputs changed')
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=8)
    files = {f.name: base.digest(f) for f in out.iterdir() if f.is_file()}
    (out / 'summary.json').write_text(json.dumps({
        'result': 'PASS', 'renode': version, 'elf_sha256': elf_sha, 'uart_cycles': uart.count,
        'input_sha256': {str(p): h for p, h in inputs.items()}, 'evidence_sha256': files,
    }, indent=2) + '\n', encoding='utf-8')
