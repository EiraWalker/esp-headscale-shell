"""Read-only acceptance checks for the ESP32-S3 common-shell build."""
import argparse
import hashlib
import importlib
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile


REQUIRED = {
    'BOARD_TARGET': '"esp32s3_devkitc/esp32s3/procpu"',
    'ESP_SIMPLE_BOOT': 'y',
    'ESP_CONSOLE_USB_SERIAL_JTAG': 'y',
    'ESPTOOLPY_FLASHSIZE_16MB': 'y',
    'ESPTOOLPY_FLASHMODE_DIO': 'y',
    'ESPTOOLPY_FLASHFREQ_40M': 'y',
    'SHELL_BACKEND_SERIAL': 'y',
    'SHELL_BACKEND_SERIAL_API_POLLING': 'y',
    'SHELL_PROMPT_UART': '"zephyr> "',
    'SHELL_BACKEND_DUMMY': 'y',
    'SHELL_DUMMY_INIT_LOG_LEVEL_NONE': 'y',
    'SHELL_CMDS': 'y',
    'SHELL_HELP': 'y',
    'SHELL_HELP_OPT_PARSE': 'y',
    'SHELL_AUTOSTART': 'y',
    'SHELL_BACKSPACE_MODE_DELETE': 'y',
    'SHELL_ECHO_STATUS': 'y',
    'SHELL_PROMPT_CHANGE': 'y',
    'SHELL_HISTORY': 'y',
    'SHELL_HISTORY_BUFFER': '512',
    'SHELL_METAKEYS': 'y',
    'SHELL_TAB': 'y',
    'SHELL_TAB_AUTOCOMPLETION': 'y',
    'SHELL_VT100_COMMANDS': 'y',
    'WIFI_USAGE_MODE_STA': 'y',
    'NET_SOCKETS_SOCKOPT_TLS': 'y',
    'TLS_CREDENTIALS_BACKEND_VOLATILE': 'y',
    'MBEDTLS_SSL_PROTO_TLS1_2': 'y',
    'MBEDTLS_KEY_EXCHANGE_PSK_ENABLED': 'y',
    'MBEDTLS_CIPHERSUITE_TLS_PSK_WITH_AES_128_GCM_SHA256': 'y',
}
DISABLED = '''SHELL_WILDCARD SHELL_ALIASES SHELL_CMDS_SELECT SHELL_BACKEND_TELNET
SHELL_BACKEND_MQTT SHELL_BACKEND_SSH SHELL_BACKEND_WEBSOCKET SHELL_BACKEND_RTT
SHELL_BACKEND_RPMSG SHELL_BACKEND_ADSP_MEMORY_WINDOW SHELL_LOG_BACKEND
SHELL_REMOTE SHELL_REMOTE_CLI KERNEL_SHELL DEVMEM_SHELL
DEVICE_SHELL DATE_SHELL NET_SHELL NET_L2_WIFI_SHELL TLS_CREDENTIALS_SHELL
MBEDTLS_SHELL REBOOT BOOTLOADER_MCUBOOT ESP_FLASH_ENCRYPTION'''.split()
ROOT_COMMANDS = {'board', 'clear', 'help', 'history', 'rem', 'resize', 'retval', 'shell'}
BOARD_COMMANDS = {'status', 'ping', 'set', 'get', 'provision', 'version', 'uptime', 'echo', 'net'}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def verify_config(out):
    config = dict(line.removeprefix('CONFIG_').split('=', 1)
                  for line in (out / '.config').read_text(encoding='utf-8').splitlines()
                  if line.startswith('CONFIG_'))
    return [f'{key}: expected {value}, got {config.get(key, "disabled")}'
            for key, value in REQUIRED.items() if config.get(key) != value] + [
        f'{key}: unexpectedly enabled' for key in DISABLED if config.get(key) == 'y']


def check_dts(out):
    chosen = (out / 'zephyr.dts').read_text(encoding='utf-8').split('chosen {', 1)[1].split('};', 1)[0]
    return [f'{key}: not on usb_serial' for key in ('console', 'shell-uart')
            if f'zephyr,{key} = &usb_serial;' not in chosen]


def linked_registrations(out):
    with (out / 'zephyr.elf').open('rb') as stream:
        elf = ELFFile(stream)
        require(elf.elfclass == 32 and elf.little_endian and elf['e_machine'] == 'EM_XTENSA',
                'Expected a little-endian Xtensa ELF32 image')
        symbols = {s.name: s for s in elf.get_section_by_name('.symtab').iter_symbols()}

        def address(name):
            return symbols[name]['st_value']

        def data(addr, length):
            offset, = elf.address_offsets(addr, length)
            stream.seek(offset)
            return stream.read(length)

        def word(addr):
            return struct.unpack('<I', data(addr, 4))[0]

        def command_name(entry):
            return data(word(entry), 32).split(b'\0', 1)[0].decode('ascii')

        start = address('_shell_root_cmds_list_start')
        end = address('_shell_root_cmds_list_end')
        roots = {command_name(word(addr)) for addr in range(start, end, 4)}
        # The root and subcommands use the same compiled shell_static_entry layout.
        root = address('_shell_board')
        base = word(word(root + 8))
        stride = symbols['_shell_board']['st_size']
        require(base == address('shell_board_cmds'), 'Unexpected board subcommand table pointer')
        size = symbols['shell_board_cmds']['st_size']
        require(size % stride == 0 and word(base + size - stride) == 0,
                'Malformed board subcommand table')
        subcommands = set()
        for addr in range(base, base + size - stride, stride):
            require(word(addr + 8) == 0 and word(addr + 12) != 0, 'Expected a leaf board command')
            subcommands.add(command_name(addr))

        start = address('_shell_list_start')
        end = address('_shell_list_end')
        stride = symbols['shell_uart']['st_size']
        instances = {name: sym['st_value'] for name, sym in symbols.items()
                     if start <= sym['st_value'] < end and sym['st_size'] == stride
                     and sym['st_info']['type'] == 'STT_OBJECT'}
        require(set(instances.values()) == set(range(start, end, stride)),
                'Unexpected objects in the shell instance table')
        # On this ELF32 target, the leading fields are prompt, iface, ctx, history, flag.
        require(len({word(addr + 8) for addr in instances.values()}) == len(instances),
                'Shell instances share a context')
        histories = {word(addr + 12) for addr in instances.values()}
        require(0 not in histories and len(histories) == len(instances),
                'Shell instances do not have separate history')
        if 'shell_tls' in instances:
            tls, usb = (instances[name] for name in ('shell_tls', 'shell_uart'))
            require(word(tls + 4) == address('terminal_iface') and
                    word(address('terminal_iface')) == address('terminal_api'),
                    'TLS shell does not use the native terminal transport')
            require(data(word(tls), 9) == data(word(usb), 9) == b'zephyr> \0' and
                    word(tls + 16) == word(usb + 16), 'TLS prompt or EOL mode differs from USB')
        return roots, subcommands, set(instances)


def verify_image(out, image):
    with tempfile.TemporaryDirectory(prefix='verify-esp-image-', dir=out.parent) as directory:
        rebuilt = Path(directory) / 'from-elf.bin'
        result = subprocess.run([sys.executable, '-B', '-m', 'esptool', '--chip', 'esp32s3',
                                 'elf2image', '--ram-only-header', '--flash-mode', 'dio',
                                 '--flash-freq', '40m', '--flash-size', '16MB', '-o', str(rebuilt),
                                 str(out / 'zephyr.elf')], capture_output=True, text=True,
                                check=False, timeout=30)
        require(result.returncode == 0, f'esptool ELF conversion failed: {result.stdout}{result.stderr}')
        require(rebuilt.read_bytes() == image, 'zephyr.bin does not match the verified zephyr.elf')


def credentials_absent(image):
    # Use the existing DPAPI reader under the current Windows user. Never print secret values.
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    values = importlib.import_module('zephyr-board').read_credentials()
    ssid, password = (values[key].encode('utf-8') for key in ('ssid', 'password'))
    psk = bytes.fromhex(values['psk'])
    require(1 <= len(ssid) <= 32 and 8 <= len(password) <= 63 and len(psk) == 32,
            'Local credential record has invalid lengths')
    provisioning_hex = (bytes([len(ssid), len(password)]) + ssid + password + psk).hex()
    return all(secret not in image for secret in (
        ssid, password, psk, values['psk'].lower().encode(), values['psk'].upper().encode(),
        provisioning_hex.encode(), provisioning_hex.upper().encode()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('zephyr_output', type=Path, help='Build’s zephyr/ output directory')
    parser.add_argument('--check-credentials', action='store_true', help='Scan with local DPAPI credentials')
    parser.add_argument('--terminal-v1', action='store_true', help='Require the native TLS shell instance')
    args = parser.parse_args()
    out = args.zephyr_output.resolve()
    errors = verify_config(out) + check_dts(out)
    try:
        roots, subcommands, instances = linked_registrations(out)
    except (KeyError, ValueError) as exc:
        raise SystemExit(f'Invalid ELF registration: {exc}') from None
    expected_instances = {'shell_uart', 'shell_dummy'}
    if args.terminal_v1:
        expected_instances.add('shell_tls')
    if instances != expected_instances:
        errors.append(f'Unexpected linked shell instances: {sorted(instances)}')
    if roots != ROOT_COMMANDS:
        errors.append(f'Unexpected root command set: {sorted(roots)}')
    if subcommands != BOARD_COMMANDS:
        errors.append(f'Unexpected board command set: {sorted(subcommands)}')
    if errors:
        raise SystemExit('\n'.join(errors))
    path = out / 'zephyr.bin'
    image = path.read_bytes()
    try:
        verify_image(out, image)
    except (ValueError, subprocess.TimeoutExpired) as exc:
        raise SystemExit(str(exc)) from None
    if args.check_credentials:
        try:
            absent = credentials_absent(image)
        except Exception:
            raise SystemExit('Could not complete the local DPAPI credential scan.') from None
        if not absent:
            raise SystemExit('Credential byte scan failed.')
        print('Credential byte scan: PASS (SSID, password, PSK, encoded provisioning frame absent)')
    print('Config, USB device tree, ELF shell instances and command sets, and matched BIN: PASS')
    print(f'{path}: {len(image)} bytes; SHA-256 {hashlib.sha256(image).hexdigest()}')


if __name__ == '__main__':
    main()
