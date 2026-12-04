/* SPDX-License-Identifier: Apache-2.0 */
#ifndef GATT_TUNNEL_H
#define GATT_TUNNEL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define GATT_TUNNEL_DEFAULT_PORT 2324U
#define GATT_TUNNEL_UUID_TEXT_SIZE 37U

typedef struct {
    char address[18];
    char service[GATT_TUNNEL_UUID_TEXT_SIZE];
    char tx[GATT_TUNNEL_UUID_TEXT_SIZE]; /* TCP -> GATT write */
    char rx[GATT_TUNNEL_UUID_TEXT_SIZE]; /* GATT notify -> TCP */
    uint16_t port;
    bool random_address;
} gatt_tunnel_config_t;

/* Strict UUID text: 4 or 8 hex digits or canonical 8-4-4-4-12. A shared
 * TX/RX UUID needs both properties. Ports 23 and 80 remain reserved. */
bool gatt_tunnel_validate(const gatt_tunnel_config_t *config);
/* Begin one authenticated attempt. No fallback to an unauthenticated link. */
int gatt_tunnel_start(const gatt_tunnel_config_t *config, uint32_t binding);
bool gatt_tunnel_active(void); /* Managed attempts only, including teardown. */
bool gatt_tunnel_ready_for(uint32_t binding);
void gatt_tunnel_stop(void);
/* Port of the captured, ready BLE epoch; zero on stale or closed epochs. */
uint16_t gatt_tunnel_port(uintptr_t session, uint32_t binding);

/* Submit at most one ATT prefix, then poll it to completion before submitting
 * another. Zero means would-block/pending; negative means close, never retry
 * an ambiguous submission. Neither call sleeps or runs NimBLE operations. */
int gatt_tunnel_tx_submit(uintptr_t session, const uint8_t *data, size_t len, uint32_t timeout_ms);
int gatt_tunnel_tx_poll(uintptr_t session);

#endif
