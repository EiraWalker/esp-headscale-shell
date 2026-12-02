/* SPDX-License-Identifier: Apache-2.0 */
#ifndef TAIL_SERVICES_H
#define TAIL_SERVICES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Optional raw DX32 stream. Register static hooks before Tailnet activation.
 * session() returns the current nonzero token only for a usable bridge.
 * All I/O and stop operations must reject stale tokens so one socket cannot
 * carry bytes into a newly USB-armed link. read(..., 0) never waits:
 * positive = bytes, zero = no data, negative = failure. write() returns
 * bytes written or <= 0 on failure, honoring a total timeout in ms.
 * stop() must return promptly, without waiting for BLE teardown. */
typedef struct {
    uintptr_t (*session)(void);
    void (*stop)(uintptr_t session);
    int (*read)(uintptr_t session, uint8_t *data, size_t size, uint32_t timeout_ms);
    int (*write)(uintptr_t session, const uint8_t *data, size_t size, uint32_t timeout_ms);
} tail_services_raw_bridge_t;

void tail_services_set_raw_bridge(const tail_services_raw_bridge_t *bridge);

/* RAM-only, one Tailnet IPv4 in host byte order. 0 revokes access. */
void tail_services_configure(uint32_t allowed_peer_host_ip);

/* Call periodically from one monitor task with the currently authenticated
 * Tailnet IPv4 in host byte order, or 0 on loss of Wi-Fi/authentication.
 * Invalid or ambiguous WireGuard interfaces leave both services disabled.
 * Changes revoke old sessions; the socket owner drains them within its poll. */
void tail_services_update(uint32_t vpn_host_ip);

#endif /* TAIL_SERVICES_H */
