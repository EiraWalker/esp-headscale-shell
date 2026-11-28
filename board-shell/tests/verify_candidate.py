"""Read-only acceptance checks for the ESP32-S3 common-shell build."""
import argparse
import hashlib
import importlib
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile


REQUIRED = {
    'BOARD_TARGET': '"esp32s3_devkitc/esp32s3/procpu"',
    'ESP_SIMPLE_BOOT': 'y',
    'ESP_CONSOLE_USB_SERIAL_JTAG': 'y',
    'ESPTOOLPY_FLASHSIZE_16MB': 'y',
    'SHELL_BACKEND_SERIAL': 'y',
    'SHELL_BACKEND_SERIAL_API_POLLING': 'y',
    'SHELL_BACKEND_DUMMY': 'y',
    'SHELL_DUMMY_INIT_LOG_LEVEL_NONE': 'y',
    'SHELL_CMDS': 'y',
    'SHELL_HELP': 'y',
    'SHELL_HELP_OPT_PARSE': 'y',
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
SHELL_BACKEND_MQTT SHELL_REMOTE SHELL_REMOTE_CLI KERNEL_SHELL DEVMEM_SHELL
DEVICE_SHELL DATE_SHELL NET_SHELL NET_L2_WIFI_SHELL TLS_CREDENTIALS_SHELL
MBEDTLS_SHELL REBOOT BOOTLOADER_MCUBOOT ESP_FLASH_ENCRYPTION'''.split()
ROOT_COMMANDS = {'board', 'clear', 'help', 'history', 'rem', 'resize', 'retval', 'shell'}
BOARD_COMMANDS = {'status', 'ping', 'set', 'get', 'provision', 'version', 'uptime', 'echo', 'net'}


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


def linked_commands(out):
    with (out / 'zephyr.elf').open('rb') as stream:
        elf = ELFFile(stream)
        assert elf.elfclass == 32 and elf.little_endian and elf['e_machine'] == 'EM_XTENSA'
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
        assert base == address('shell_board_cmds')
        size = symbols['shell_board_cmds']['st_size']
        assert size % stride == 0 and word(base + size - stride) == 0
        subcommands = set()
        for addr in range(base, base + size - stride, stride):
            assert word(addr + 8) == 0 and word(addr + 12) != 0, 'Expected leaf command'
            subcommands.add(command_name(addr))
        return roots, subcommands


def credentials_absent(image):
    # Use the existing DPAPI reader under the current Windows user. Never print secret values.
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    values = importlib.import_module('zephyr-board').read_credentials()
    ssid, password = (values[key].encode('utf-8') for key in ('ssid', 'password'))
    psk = bytes.fromhex(values['psk'])
    assert 1 <= len(ssid) <= 32 and 8 <= len(password) <= 63 and len(psk) == 32
    provisioning_hex = (bytes([len(ssid), len(password)]) + ssid + password + psk).hex()
    return all(secret not in image for secret in (
        ssid, password, psk, values['psk'].lower().encode(), values['psk'].upper().encode(),
        provisioning_hex.encode(), provisioning_hex.upper().encode()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('zephyr_output', type=Path, help='Build’s zephyr/ output directory')
    parser.add_argument('--check-credentials', action='store_true', help='Scan with local DPAPI credentials')
    args = parser.parse_args()
    out = args.zephyr_output.resolve()
    errors = verify_config(out) + check_dts(out)
    roots, subcommands = linked_commands(out)
    if roots != ROOT_COMMANDS:
        errors.append(f'Unexpected root command set: {sorted(roots)}')
    if subcommands != BOARD_COMMANDS:
        errors.append(f'Unexpected board command set: {sorted(subcommands)}')
    if errors:
        raise SystemExit('\n'.join(errors))
    path = out / 'zephyr.bin'
    image = path.read_bytes()
    if args.check_credentials:
        try:
            absent = credentials_absent(image)
        except Exception:
            raise SystemExit('Could not complete the local DPAPI credential scan.') from None
        if not absent:
            raise SystemExit('Credential byte scan failed.')
        print('Credential byte scan: PASS (SSID, password, PSK, encoded provisioning frame absent)')
    print(f'Config, USB device tree, ELF root and board command sets: PASS')
    print(f'{path}: {len(image)} bytes; SHA-256 {hashlib.sha256(image).hexdigest()}')


if __name__ == '__main__':
    main()
