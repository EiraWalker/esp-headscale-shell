/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
#include <stddef.h>
#include <stdint.h>

/* A physical console submits requests to the network owner. Zero means queued,
 * not connected. Replies are synchronous and must not include credentials. */
enum board_net_command {
    BOARD_NET_WIFI_SCAN, BOARD_NET_WIFI_CONNECT, BOARD_NET_WIFI_DISCONNECT,
    BOARD_NET_WIFI_RECONNECT, BOARD_NET_WIFI_STATUS,
    BOARD_NET_HEAD_URL, BOARD_NET_HEAD_KEY, BOARD_NET_HEAD_UP, BOARD_NET_HEAD_DOWN,
    BOARD_NET_HEAD_STATUS, BOARD_NET_HEAD_PEERS, BOARD_NET_HEAD_RECONNECT,
};
typedef struct {
    enum board_net_command command;
    /* Exactly 32 SSID bytes are allowed; strings always have a terminator. */
    char ssid[33];
    char value[96]; /* Wi-Fi password, HTTPS authority, or auth key; wipe after submission. */
} board_net_request_t;
typedef void (*board_net_line_fn)(void *ctx, const char *line);
int board_network_command(const board_net_request_t *request, board_net_line_fn emit, void *ctx);
