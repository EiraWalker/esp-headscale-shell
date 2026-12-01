# SPDX-License-Identifier: Apache-2.0
cmake_minimum_required(VERSION 3.20.0)
set(CONF_FILE terminal_fixture.conf)
option(BOARD_SHELL_BLE_FIXTURE "Exercise the BLE shell instead of the TLS terminal" OFF)
if(BOARD_SHELL_BLE_FIXTURE)
  list(APPEND EXTRA_CONF_FILE ble_terminal_fixture.conf)
endif()
find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
if(BOARD_SHELL_BLE_FIXTURE)
  project(board_ble_terminal_fixture)
else()
  project(board_tls_terminal_fixture)
endif()
include(../zephyr_shell_completion.cmake)
board_shell_patch_completion()
target_include_directories(app PRIVATE .)
if(BOARD_SHELL_BLE_FIXTURE)
  # Use real Zephyr Bluetooth declaration macros, but do not enable the host
  # stack: this target substitutes the peer/radio-facing API functions only.
  target_compile_definitions(app PRIVATE CONFIG_BT=1 CONFIG_BT_SMP=1
    CONFIG_BT_MAX_CONN=1 CONFIG_BT_SMP_SC_ONLY=1 CONFIG_BT_BONDING_REQUIRED=1
    CONFIG_BT_SMP_APP_PAIRING_ACCEPT=1 CONFIG_BT_DEVICE_NAME="Zephyr Shell")
  set_source_files_properties(../src/main.c PROPERTIES COMPILE_DEFINITIONS main=fixture_unused_board_main)
  target_sources(app PRIVATE ../src/main.c ../src/board_ble_shell.c ble_terminal_fixture.c)
  zephyr_linker_sources(ROM_SECTIONS ble_terminal_fixture.ld)
else()
  target_sources(app PRIVATE terminal_fixture.c)
endif()
