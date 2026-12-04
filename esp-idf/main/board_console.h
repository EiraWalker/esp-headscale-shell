/* SPDX-License-Identifier: Apache-2.0 */
#ifndef BOARD_CONSOLE_H
#define BOARD_CONSOLE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "board_network_commands.h"

#define BOARD_CONSOLE_PROMPT "esp-idf> "
#define BOARD_CONSOLE_LINE_SIZE 192  /* Legacy line, including terminator. */
#define BOARD_CONSOLE_EDITOR_SIZE 256
#define BOARD_CONSOLE_VALUE_SIZE 96
#define BOARD_CONSOLE_HISTORY_SIZE 512
#define BOARD_CONSOLE_PHYSICAL_USB 1U
#define BOARD_CONSOLE_AUTHORIZED_TAILNET 2U

typedef struct board_console board_console_t;

/* Consume/copy ALL bytes synchronously, or return false; no text conversion.
 * The core latches a write failure until reinitialized. One owner calls a
 * given console; writing asynchronously must be serialized by its transport.
 */
typedef bool (*board_console_write_fn)(void *ctx, const uint8_t *data, size_t len);
typedef void (*board_console_lock_fn)(void *ctx);

typedef struct {
    char value[BOARD_CONSOLE_VALUE_SIZE];
    board_console_lock_fn lock;
    board_console_lock_fn unlock;
    void *ctx;
} board_console_shared_t;

typedef struct {
    uint64_t uptime_ms;
    int32_t net_error;
    bool provisioned;
    char ipv4[16];                       /* LAN/DHCP IPv4, not the Tailnet IP */
} board_console_status_t;

typedef struct {
    /* Status is initialized to zeros and "0.0.0.0" before the optional hook. */
    void (*read_status)(void *ctx, board_console_status_t *status);
    /* Complete BOARD version line with no newline, e.g. BOARD esp32s3 ESP-IDF v5.x. */
    const char *(*version)(void *ctx);
    /* Admin console only. Begin writes its READY/error reply and returns true
     * to capture input without echo or history. Input returns true for the
     * terminating CR, LF or Ctrl+C. On earlier rejection, return true and
     * the core discards to that boundary before painting the prompt. CRLF
     * at each boundary is one Enter. Clients must wait for READY. The
     * application owns validation, scrubbing, and volatile storage. Provision
     * is for Wi-Fi/legacy TLS; Tailnet and MSH use separate pairs of hooks.
     */
    bool (*provision_begin)(void *ctx, board_console_t *console);
    bool (*provision_input)(void *ctx, board_console_t *console, uint8_t byte);
    bool (*tailnet_begin)(void *ctx, board_console_t *console);
    bool (*tailnet_input)(void *ctx, board_console_t *console, uint8_t byte);
    bool (*msh_begin)(void *ctx, board_console_t *console);
    bool (*msh_input)(void *ctx, board_console_t *console, uint8_t byte);
    void (*ble_arm)(void *ctx, board_console_t *console);
    /* Optional status-returning variant, preferred when set. */
    int (*ble_arm_result)(void *ctx, board_console_t *console);
    int (*gatt_command)(board_console_t *console, size_t argc, char *const argv[]);
    int (*network_command)(void *ctx, const board_net_request_t *request,
                           board_net_line_fn emit, void *emit_ctx);
} board_console_hooks_t;

/* Explicit fixed storage for static allocation or transport-task stack.
 * Treat members as private; see init for resetting/reusing a connection.
 */
struct board_console {
    board_console_write_fn write;
    void *write_ctx;
    board_console_shared_t *shared;
    const board_console_hooks_t *hooks;
    void *hook_ctx;
    bool (*capture_input)(void *ctx, board_console_t *console, uint8_t byte);
    unsigned flags;
    int last_result;
    uint64_t resize_started_ms;
    uint64_t secret_started_ms;
    board_net_request_t secret_request;
    uint8_t secret_used, secret_limit;
    bool secret_invalid;
    uint16_t len, cursor, history_used, history_pos, draft_cursor;
    uint16_t terminal_columns, csi_row, csi_parameter;
    uint8_t escape, previous_eol, utf8_used, utf8_needed, csi_digits;
    char utf8[4];
    bool failed, oversized, csi_extra, csi_separator, discard_capture_tail, resize_pending;
    char line[BOARD_CONSOLE_EDITOR_SIZE];
    char draft[BOARD_CONSOLE_EDITOR_SIZE];
    char history[BOARD_CONSOLE_HISTORY_SIZE];
};

/* Initialize one shared instance per boot. Lock/unlock must be supplied as a
 * pair for concurrent transports; locks protect data only, never network I/O.
 */
void board_console_shared_init(board_console_shared_t *shared, board_console_lock_fn lock,
                               board_console_lock_fn unlock, void *ctx);
/* Mark physical USB or a Tailnet Shell connection already admitted by the
 * WireGuard listener. LAN TLS, BLE and legacy framing remain restricted.
 * Hooks and shared outlive the console.
 */
void board_console_init(board_console_t *console, board_console_write_fn write, void *write_ctx,
                        unsigned flags, board_console_shared_t *shared,
                        const board_console_hooks_t *hooks, void *hook_ctx);
/* Print just the prompt; TLS handles its ACK and initial CRLF before this. */
bool board_console_prompt(board_console_t *console);
bool board_console_feed(board_console_t *console, const uint8_t *data, size_t len);
/* Expire a hidden prompt even while the transport is idle. */
bool board_console_poll(board_console_t *console);
/* Execute one restricted legacy line (no CR/LF, NUL, or other control bytes).
 * No echo, history, prompt, or negotiation. Transport owns CR filtering,
 * the byte-exact :terminal-v1 upgrade, and any legacy prompt framing.
 */
bool board_console_legacy(board_console_t *console, const uint8_t *line, size_t len);
/* Send trusted device-authored text to the bound transport; useful in hooks. */
bool board_console_write(board_console_t *console, const char *text);

#endif /* BOARD_CONSOLE_H */
