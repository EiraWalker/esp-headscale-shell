# SPDX-License-Identifier: Apache-2.0
cmake_minimum_required(VERSION 3.20.0)
set(CONF_FILE terminal_fixture.conf)
find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(board_tls_terminal_fixture)
include(../zephyr_shell_completion.cmake)
board_shell_patch_completion()
target_include_directories(app PRIVATE .)
target_sources(app PRIVATE terminal_fixture.c)
