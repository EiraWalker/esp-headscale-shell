/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
#include "board_console.h"
#include "provision.h"

/* Each admin console owns its own frame, scan ticket and output. */
typedef struct {
    struct {
        char hex[2 * TAIL_FRAME_BYTES];
        size_t used;
        int64_t deadline;
        bool overflow;
    } frame;
    uint32_t scan_ticket;
} board_admin_session_t;

extern board_console_shared_t board_shared;
extern const board_console_hooks_t board_hooks;
void board_admin_ack(board_admin_session_t *session);
bool board_admin_poll(board_admin_session_t *session, board_console_t *console);
/* Device-authored USB output only; not syslog, network or BLE. */
void board_usb_notice(const char *message);
