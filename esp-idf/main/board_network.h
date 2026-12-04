/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "board_network_commands.h"
#include "esp_err.h"

/* USB-only entry points. The caller owns the physical transport boundary. */
int board_submit_wifi_frame(const char *hex, size_t len);
int board_submit_tail_frame(const char *hex, size_t len);
esp_err_t board_network_start(void);
/* Returns zero on admission and leaves *ticket unchanged on failure. Keep the
 * nonzero ticket in the originating session and ACK after its reply drains. */
int board_network_scan_request(uint32_t *ticket);
void board_network_scan_acknowledged(uint32_t ticket);
/* False while pending; otherwise drains a result at most once or silently
 * finishes a stale ticket. Results expire 30 seconds after completion. Emit
 * runs synchronously with no CRLF; NULL discards an already completed result. */
bool board_network_scan_report(uint32_t ticket, board_net_line_fn emit, void *ctx);
bool board_wifi_provisioned(void);
/* Host byte order: zero until the corresponding interface is ready. */
uint32_t board_sta_address(void);
uint32_t board_tail_address(void);
