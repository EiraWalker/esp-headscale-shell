# SPDX-License-Identifier: Apache-2.0
"""Run the qemu_x86_64 terminal fixture without a host network or SLIP peer."""

import argparse
from pathlib import Path
import subprocess
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('build', type=Path)
    parser.add_argument('--qemu', type=Path, required=True)
    parser.add_argument('--objcopy', type=Path, required=True)
    args = parser.parse_args()
    image = args.build.resolve() / 'zephyr'
    serial = args.build / 'terminal-fixture.log'
    serial.unlink(missing_ok=True)

    # Match the pinned qemu_x86_64 runner's split of the kernel ELF.
    for flags, source, target in (
        (['-O', 'elf32-i386'], 'zephyr.elf', 'zephyr-qemu.elf'),
        (['-j', '.locore'], 'zephyr-qemu.elf', 'zephyr-qemu-locore.elf'),
        (['-R', '.locore'], 'zephyr-qemu.elf', 'zephyr-qemu-main.elf'),
    ):
        subprocess.run([args.objcopy.resolve(), *flags, image / source, image / target],
                       check=True)

    loader = (image / 'zephyr-qemu-main.elf').as_posix().replace(',', ',,')
    cmd = [args.qemu.resolve(), '-m', '32', '-cpu', 'qemu64,+x2apic,mmx,mmxext,sse,sse2',
           '-machine', 'q35', '-machine', 'acpi=off', '-smp', 'cpus=2',
           '-serial', 'file:' + serial.resolve().as_posix().replace(',', ',,'), '-serial', 'null',
           '-monitor', 'stdio', '-display', 'none', '-no-reboot', '-net', 'none',
           '-device', 'loader,file=' + loader, '-kernel', image / 'zephyr-qemu-locore.elf']
    success = b'TERMINAL FIXTURE PASS'
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                          stderr=subprocess.PIPE) as proc:
        try:
            deadline = time.monotonic() + 10
            while proc.poll() is None and time.monotonic() < deadline:
                if serial.exists():
                    output = serial.read_bytes()
                    if success in output or b'ZEPHYR FATAL ERROR' in output:
                        break
                time.sleep(0.05)
        finally:
            try:
                _, errors = proc.communicate(b'quit\n' if proc.poll() is None else None, timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                _, errors = proc.communicate()
    output = serial.read_bytes() if serial.exists() else b''
    print(output.decode(errors='replace'), end='')
    if proc.returncode or success not in output or b'ZEPHYR FATAL ERROR' in output:
        raise SystemExit(f'QEMU fixture failed (exit {proc.returncode})\n'
                         f'{errors.decode(errors="replace")}')


if __name__ == '__main__':
    main()
