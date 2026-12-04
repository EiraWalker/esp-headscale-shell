#!/usr/bin/env bash
# Compile and run the portable application and simulated transport tests.
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
: "${CC:=cc}"
: "${PYTHON:=python3}"
export CC
TMP=$(mktemp -d "${TMPDIR:-/tmp}/board-idf-host.XXXXXX")
trap 'rm -rf -- "$TMP"' EXIT
export TMPDIR="$TMP"
compile_run() {
    local label=$1
    shift
    "$CC" -std=c11 -Wall -Wextra -Werror -Imain "$@" -o "$TMP/$label"
    "$TMP/$label"
}
compile_run console main/board_console.c tests/console_test.c
compile_run provision main/provision.c tests/test_provision.c
compile_run lan-protocol tests/test_lan_protocol.c main/board_console.c
compile_run tail-protocol tests/test_tail_services.c main/board_console.c
"$PYTHON" -B -m unittest discover -s tests -p test_provision_cli.py -v
"$PYTHON" -B tests/test_headscale_acceptance.py -v
"$PYTHON" -B tests/test_network_station.py
"$PYTHON" -B tests/test_tail_runtime.py --scratch "$TMP"
"$PYTHON" -B tests/ble_contract.py
"$PYTHON" -B tests/dx32_contract.py
"$PYTHON" -B tests/test_gatt_control.py --scratch "$TMP"
