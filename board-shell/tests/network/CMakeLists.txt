# SPDX-License-Identifier: Apache-2.0
cmake_minimum_required(VERSION 3.20.0)
find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(board_tls_network_fixture)
include(../../zephyr_shell_completion.cmake)
board_shell_patch_completion()
zephyr_include_directories(../../src)
target_include_directories(app PRIVATE ..)
target_sources(app PRIVATE network_fixture.c ../../src/board_http.c)
