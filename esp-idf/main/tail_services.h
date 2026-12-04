/* SPDX-License-Identifier: Apache-2.0 */
#ifndef TAIL_SERVICES_H
#define TAIL_SERVICES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Plug in one static nonblocking byte stream. Nonzero session tokens and
 * every operation below are scoped to a single BLE epoch. read returns bytes,
 * zero for empty, or a negative error. Submit returns a queued prefix (zero
 * to retry before submission); poll returns its completed length, zero while
 * pending, or a negative error. Stop revokes the token without waiting. */
typedef struct {
    uintptr_t (*session)(void);
    uint16_t (*port)(uintptr_t session, uint32_t binding);
    void (*stop)(uintptr_t session);
    int (*read)(uintptr_t session, uint8_t *data, size_t size, uint32_t timeout_ms);
    int (*submit)(uintptr_t session, const uint8_t *data, size_t size, uint32_t timeout_ms);
    int (*poll)(uintptr_t session);
} tail_services_raw_bridge_t;

void tail_services_set_raw_bridge(const tail_services_raw_bridge_t *bridge);

/* Current admitted WireGuard service generation, or zero while unavailable.
 * Used by the local tunnel manager to invalidate in-progress BLE setup. */
uint32_t tail_services_raw_generation(void);
uint16_t tail_services_raw_listening(void);

/* RAM-only, one Tailnet IPv4 in host byte order. 0 revokes access. */
void tail_services_configure(uint32_t allowed_peer_host_ip);

/* Call periodically from one monitor task with the currently authenticated
 * Tailnet IPv4 in host byte order, or 0 on loss of Wi-Fi/authentication.
 * Invalid or ambiguous WireGuard interfaces leave both services disabled.
 * Changes revoke old sessions; the socket owner drains them within its poll. */
void tail_services_update(uint32_t vpn_host_ip);

#endif /* TAIL_SERVICES_H */
