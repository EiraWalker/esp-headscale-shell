# SPDX-License-Identifier: Apache-2.0
"""Boot the Zephyr network fixture with QEMU SLIRP and loopback-only host forwards."""

import argparse
import json
from pathlib import Path
import re
import subprocess


def prepare_images(build: Path):
    cache = (build / 'CMakeCache.txt').read_text(encoding='utf-8')
    match = re.search(r'^CMAKE_OBJCOPY:FILEPATH=(.+)$', cache, re.MULTILINE)
    if match is None:
        raise ValueError('CMAKE_OBJCOPY is missing from the build cache')
    objcopy = match[1]
    image = build / 'zephyr'
    combined = image / 'network-qemu.elf'
    locore = image / 'network-qemu-locore.elf'
    main = image / 'network-qemu-main.elf'
    # Match the pinned Zephyr qemu_x86_64 runner's ELF layout.
    subprocess.run([objcopy, '-O', 'elf32-i386', image / 'zephyr.elf', combined], check=True)
    subprocess.run([objcopy, '-j', '.locore', combined, locore], check=True)
    subprocess.run([objcopy, '-R', '.locore', combined, main], check=True)
    return locore, main


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('build', type=Path)
    qemu = parser.add_mutually_exclusive_group(required=True)
    qemu.add_argument('--qemu', type=Path, help='native QEMU executable with user networking')
    qemu.add_argument('--wsl-wrapper', help='absolute Linux path to a bash QEMU wrapper with SLIRP')
    parser.add_argument('--wsl-distro', default='Ubuntu')
    parser.add_argument('--shell-port', type=int, default=12323)
    parser.add_argument('--http-port', type=int, default=18443)
    parser.add_argument('--serial-log', type=Path)
    parser.add_argument('--pcap', type=Path, help='optional fixture-only Ethernet capture')
    parser.add_argument('--lifetime', type=int, help='stop this QEMU instance after N seconds')
    args = parser.parse_args()
    if not (1 <= args.shell_port <= 65535 and 1 <= args.http_port <= 65535 and
            args.shell_port != args.http_port):
        parser.error('host ports must be distinct and in 1..65535')
    if args.lifetime is not None and args.lifetime <= 0:
        parser.error('lifetime must be positive')

    build = args.build.resolve()
    locore, main_image = prepare_images(build)
    serial = (args.serial_log or build / 'network-fixture-serial.log').resolve()
    prefix = ['wsl.exe', '-d', args.wsl_distro, '-e'] if args.wsl_wrapper else []

    def qemu_path(path):
        if prefix:
            return subprocess.check_output([*prefix, 'wslpath', '-a', '-u', str(path)],
                                           text=True).strip()
        return path.as_posix()

    if prefix:
        # The inner watchdog still expires if a bounded Windows launcher is killed.
        watchdog = ['timeout', '-k', '3s', f'{args.lifetime + 5}s'] if args.lifetime else []
        launch = [*prefix, *watchdog, 'bash', args.wsl_wrapper]
    else:
        launch = [str(args.qemu.resolve())]
    netdev = ('user,id=n0,restrict=on,'
              f'hostfwd=tcp:127.0.0.1:{args.shell_port}-10.0.2.15:2323,'
              f'hostfwd=tcp:127.0.0.1:{args.http_port}-10.0.2.15:8443')
    cmd = [*launch, '-m', '32', '-cpu', 'qemu64,+x2apic,mmx,mmxext,sse,sse2',
           '-machine', 'q35,acpi=off', '-smp', 'cpus=2', '-nodefaults', '-no-reboot',
           '-serial', 'file:' + qemu_path(serial).replace(',', ',,'), '-serial', 'null',
           '-qmp', 'stdio', '-display', 'none', '-netdev', netdev,
           '-device', 'e1000,netdev=n0,addr=0x02',
           '-device', 'loader,file=' + qemu_path(main_image).replace(',', ',,'),
           '-kernel', qemu_path(locore)]
    if args.pcap:
        cmd += ['-object', 'filter-dump,id=wire,netdev=n0,file=' +
                qemu_path(args.pcap.resolve()).replace(',', ',,')]
    print(f'Guest serial log: {serial}', flush=True)
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL) as proc:
        try:
            return proc.wait(timeout=args.lifetime)
        except (KeyboardInterrupt, subprocess.TimeoutExpired):
            # Ask only this QEMU instance to exit; do not stop WSL or other VMs.
            assert proc.stdin is not None
            try:
                for command in ('qmp_capabilities', 'quit'):
                    proc.stdin.write(json.dumps({'execute': command}).encode() + b'\n')
                proc.stdin.flush()
                return proc.wait(timeout=5)
            except (OSError, subprocess.TimeoutExpired):
                proc.kill()
                return proc.wait()


if __name__ == '__main__':
    raise SystemExit(main())
