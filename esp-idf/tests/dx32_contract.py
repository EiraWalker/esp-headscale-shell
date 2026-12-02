#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Exercise the production DX32 central with a narrow, scripted SDK boundary."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from run_msh_source import STEPS, require, sha, verify

HERE = Path(__file__).resolve().parent
MAIN = HERE.parent / "main"
SDK_HEADERS = (
    "esp_random.h", "esp_timer.h", "freertos/FreeRTOS.h", "freertos/task.h",
    "host/ble_hs.h", "host/ble_sm.h", "host/ble_store.h", "nimble/nimble_port.h",
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--msh-captures', type=Path, help='evidence directory produced by run_msh_source.py')
    args = parser.parse_args()
    replay = []
    if args.msh_captures:
        captures = args.msh_captures.resolve()
        summary = json.loads((captures / 'summary.json').read_text(encoding='utf-8'))
        require(summary['result'] == 'PASS', 'Renode run did not pass')
        for name, digest in verify(captures).items():
            require(summary['output_sha256'][name] == digest, f'Changed USART capture: {name}')
        for name, input_bytes, _ in STEPS:
            source = captures / f'{name}.input.bin'
            require(source.read_bytes() == input_bytes and summary['input_sha256'][source.name] == sha(input_bytes),
                    f'Changed input: {source.name}')
            replay.extend((str(source), str(captures / f'{name}.uart')))
    scratch = os.environ.get("DX32_TEST_TMPDIR")
    with tempfile.TemporaryDirectory(prefix="dx32-contract-", dir=scratch) as tmp:
        temp = Path(tmp)
        for name in SDK_HEADERS:
            wrapper = temp / name
            wrapper.parent.mkdir(parents=True, exist_ok=True)
            wrapper.write_text('#include "dx32_fake_sdk.h"\n', encoding="ascii")
        compiler = os.environ.get("CC") or shutil.which("gcc") or "cc"
        runner = temp / ("dx32_contract.exe" if os.name == "nt" else "dx32_contract")
        subprocess.run([
            compiler, "-std=c11", "-O1", "-Wall", "-Wextra", "-Werror",
            "-I", str(temp), "-I", str(HERE), "-I", str(MAIN),
            str(MAIN / "dx32_bridge.c"), str(HERE / "dx32_contract.c"), "-o", str(runner),
        ], check=True)
        subprocess.run([str(runner), *replay], check=True)


if __name__ == "__main__":
    main()
