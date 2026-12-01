/* SPDX-License-Identifier: Apache-2.0 */
#ifndef BOARD_BLE_SHELL_H
#define BOARD_BLE_SHELL_H

#include <zephyr/shell/shell.h>

int board_ble_arm(const struct shell *sh, size_t argc, char **argv);

#endif