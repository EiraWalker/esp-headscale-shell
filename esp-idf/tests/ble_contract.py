#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Compile the production BLE module against a narrow callback-only host fixture."""
import os
from pathlib import Path
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
MAIN = HERE.parent / "main"
SDK_HEADERS = (
    "esp_random.h", "esp_timer.h", "freertos/FreeRTOS.h", "freertos/task.h",
    "host/ble_hs.h", "host/ble_sm.h", "host/ble_store.h", "host/util/util.h",
    "nimble/nimble_port.h", "nimble/nimble_port_freertos.h",
    "services/gap/ble_svc_gap.h", "services/gatt/ble_svc_gatt.h",
)


def main():
    # Windows/MSYS may supply a POSIX TMPDIR even to native Python. Prefer
    # an explicitly supplied native scratch directory.
    scratch = os.environ.get("BLE_TEST_TMPDIR")
    with tempfile.TemporaryDirectory(prefix="ble-contract-", dir=scratch) as tmp:
        temp = Path(tmp)
        for name in SDK_HEADERS:
            wrapper = temp / name
            wrapper.parent.mkdir(parents=True, exist_ok=True)
            wrapper.write_text('#include "ble_fake_sdk.h"\n', encoding="ascii")
        runner = temp / ("ble_contract.exe" if os.name == "nt" else "ble_contract")
        extra_flags = ["-D_CRT_SECURE_NO_WARNINGS"] if os.name == "nt" else []
        subprocess.run([
            os.environ.get("CC", "gcc"), "-std=c11", "-Wall", "-Wextra", "-Werror",
            *extra_flags,
            "-I", str(temp), "-I", str(HERE), "-I", str(MAIN),
            str(MAIN / "ble_console.c"), str(MAIN / "board_console.c"),
            str(HERE / "ble_fake_sdk.c"), str(HERE / "ble_contract.c"), "-o", str(runner),
        ], check=True)
        subprocess.run([str(runner)], check=True)


if __name__ == "__main__":
    main()
