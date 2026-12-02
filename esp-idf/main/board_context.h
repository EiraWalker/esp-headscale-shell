/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
#include "board_console.h"
extern board_console_shared_t board_shared;
extern const board_console_hooks_t board_hooks;
/* Device-authored USB output only; not syslog, network or BLE. */
void board_usb_notice(const char *message);
