#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Exercise the real USB command router and tunnel control with scripted SDK calls."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from dx32_contract import HERE, MAIN, SDK_HEADERS

NVS_H = '''
#include <stddef.h>
#define ESP_OK 0
#define ESP_ERR_NVS_NOT_INITIALIZED 0x1101
#define ESP_ERR_NVS_READ_ONLY 0x1104
#define ESP_ERR_NVS_NOT_ENOUGH_SPACE 0x1105
#define ESP_ERR_NVS_INVALID_NAME 0x1106
#define ESP_ERR_NVS_INVALID_HANDLE 0x1107
#define ESP_ERR_NVS_REMOVE_FAILED 0x1108
#define ESP_ERR_NVS_VALUE_TOO_LONG 0x110e
#define NVS_READONLY 0
#define NVS_READWRITE 1
typedef int esp_err_t;
typedef int nvs_handle_t;
esp_err_t nvs_open(const char *name, int mode, nvs_handle_t *out);
esp_err_t nvs_get_blob(nvs_handle_t handle, const char *key, void *out, size_t *size);
esp_err_t nvs_set_blob(nvs_handle_t handle, const char *key, const void *data, size_t size);
esp_err_t nvs_commit(nvs_handle_t handle);
void nvs_close(nvs_handle_t handle);
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--scratch', type=Path)
    args = parser.parse_args()
    compiler = os.environ.get('CC') or shutil.which('gcc') or 'cc'
    with tempfile.TemporaryDirectory(prefix='gatt-control-', dir=args.scratch) as tmp:
        root = Path(tmp)
        for name in SDK_HEADERS:
            wrapper = root / name
            wrapper.parent.mkdir(parents=True, exist_ok=True)
            wrapper.write_text('#include "dx32_fake_sdk.h"\n', encoding='ascii')
        (root / 'nvs.h').write_text(NVS_H, encoding='ascii')
        test = root / ('test.exe' if os.name == 'nt' else 'test')
        subprocess.run([compiler, '-std=c11', '-O1', '-Wall', '-Wextra', '-Werror',
                        '-I', str(root), '-I', str(HERE), '-I', str(MAIN), str(MAIN / 'board_console.c'),
                        str(MAIN / 'gatt_tunnel_control.c'), str(HERE / 'test_gatt_control.c'),
                        '-o', str(test)], check=True)
        subprocess.run([str(test)], check=True)


if __name__ == '__main__':
    main()
