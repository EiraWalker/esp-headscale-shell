/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"

/* USB-only entry points. The caller owns the physical transport boundary. */
int board_submit_wifi_frame(const char *hex, size_t len);
int board_submit_tail_frame(const char *hex, size_t len);
esp_err_t board_network_start(void);
bool board_wifi_provisioned(void);
/* Host byte order: zero until the corresponding interface is ready. */
uint32_t board_sta_address(void);
uint32_t board_tail_address(void);
