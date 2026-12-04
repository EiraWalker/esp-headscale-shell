# SPDX-License-Identifier: Apache-2.0
"""Check firmware STA policy at the driver boundary with a host C compiler."""
import os
from pathlib import Path
import re
import subprocess
import tempfile


SOURCE = Path(__file__).resolve().parents[1] / 'main' / 'board_network.c'


def definition(source, name):
    match = re.search(rf'^static (?:void|bool) {name}\([^\n]*\)\n\{{\n.*?^\}}', source, re.M | re.S)
    assert match, f'missing firmware function: {name}'
    return match[0]


def main():
    source = SOURCE.read_text(encoding='utf-8')
    probe = '''
#include <assert.h>
#include <stdbool.h>
#include <stdatomic.h>
#include <stdint.h>

typedef enum { WIFI_AUTH_OPEN, WIFI_AUTH_WEP, WIFI_AUTH_WPA_PSK, WIFI_AUTH_WPA2_PSK,
               WIFI_AUTH_WPA_WPA2_PSK, WIFI_AUTH_WPA3_PSK, WIFI_AUTH_WPA2_WPA3_PSK } wifi_auth_mode_t;
struct station_config { uint8_t password[64]; };
struct network { bool lan_announced; void *client; };
static _Atomic uint32_t sta_ip;
static unsigned rebinds, notices;
static uint32_t listener;
static bool lan_shell_update(uint32_t ip) { listener = ip; return true; }
static int microlink_rebind(void *client) { assert(client); ++rebinds; return 0; }
static void notice_address(const char *prefix, uint32_t ip, const char *suffix) {
    assert(prefix && suffix && listener == ip && ip);
    ++notices;
}
''' + '\n'.join(definition(source, name) for name in ('station_address', 'station_expected_auth')) + '''
int main(void) {
    struct station_config open = {0}, secured = {.password = "passphrase"};
    assert(station_expected_auth(&open, WIFI_AUTH_OPEN));
    assert(!station_expected_auth(&open, WIFI_AUTH_WPA2_PSK));
    assert(station_expected_auth(&secured, WIFI_AUTH_WPA_WPA2_PSK));
    assert(station_expected_auth(&secured, WIFI_AUTH_WPA2_PSK));
    assert(station_expected_auth(&secured, WIFI_AUTH_WPA2_WPA3_PSK));
    assert(station_expected_auth(&secured, WIFI_AUTH_WPA3_PSK));
    assert(!station_expected_auth(&secured, WIFI_AUTH_OPEN));
    assert(!station_expected_auth(&secured, WIFI_AUTH_WEP));
    assert(!station_expected_auth(&secured, WIFI_AUTH_WPA_PSK));

    struct network n = {0};
    station_address(&n, 1);
    assert(listener == 1 && rebinds == 0 && notices == 1);
    n.client = &n;
    station_address(&n, 1);
    assert(listener == 1 && rebinds == 0 && notices == 1);
    station_address(&n, 2);
    assert(listener == 2 && rebinds == 1 && notices == 2);
    station_address(&n, 0);
    assert(listener == 0 && rebinds == 1 && notices == 2);
    return 0;
}
'''
    with tempfile.TemporaryDirectory(prefix='network-station-') as tmp:
        work = Path(tmp)
        code, exe = work / 'probe.c', work / 'probe'
        code.write_text(probe, encoding='ascii')
        subprocess.run([os.environ.get('CC', 'cc'), '-std=c11', '-Wall', '-Wextra', '-Werror',
                        '-Wno-unused-function', str(code), '-o', str(exe)], check=True)
        subprocess.run([str(exe)], check=True, cwd=work)
    print('STA compatibility PASS: WPA/WPA2 threshold, no downgrade, DHCP address rebind')


if __name__ == '__main__':
    main()
