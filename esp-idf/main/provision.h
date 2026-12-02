/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define WIFI_FRAME_BYTES (2 + 32 + 63 + 32)
#define TAIL_FRAME_BYTES (2 + 63 + 95 + 4)
#define MSH_FRAME_BYTES 8

struct board_wifi_provision {
    uint8_t ssid[33];
    uint8_t password[64];
    uint8_t lan_psk[32];
};

struct board_tail_provision {
    char login_server[64];
    char auth_key[96];
    uint32_t allowed_peer;
};

struct board_msh_provision {
    char address[18];              /* Canonical human/Bluetooth byte order */
    bool random_address;
    bool allow_unsecured;
};

/* Decode complete hex USB frames without changing out on failure. */
bool board_decode_wifi(const char *hex, size_t n, const char *exact_ssid,
                       struct board_wifi_provision *out);
bool board_decode_tail(const char *hex, size_t n, struct board_tail_provision *out);
bool board_decode_msh(const char *hex, size_t n, struct board_msh_provision *out);
void board_secret_clear(void *object, size_t n);
