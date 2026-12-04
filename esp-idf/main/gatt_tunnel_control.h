/* SPDX-License-Identifier: Apache-2.0 */
#ifndef GATT_TUNNEL_CONTROL_H
#define GATT_TUNNEL_CONTROL_H

#include "board_console.h"

/* Control/configuration are owned exclusively by the physical USB task. */
void board_gatt_control_init(void);
void board_gatt_control_poll(void);
int board_gatt_control_command(board_console_t *console, size_t argc, char *const argv[]);

#endif
