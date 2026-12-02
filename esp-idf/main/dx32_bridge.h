/* SPDX-License-Identifier: Apache-2.0 */
#ifndef DX32_BRIDGE_H
#define DX32_BRIDGE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Start one connection attempt to the exact colon-delimited GAP address and
 * its public/random type. The bridge acquires the already initialized shared
 * BLE host; returns 0 for queued or negative errno. No automatic reconnect.
 * allow_unsecured is per attempt and must only be granted by physically armed
 * USB; it bypasses Bluetooth peer authentication and permits cleartext. */
int dx32_bridge_start(const char *addr, bool random, bool allow_unsecured);
bool dx32_bridge_active(void); /* Includes setup and GAP teardown. */
bool dx32_bridge_ready(void);  /* Secured (or explicitly opted out) and subscribed. */
/* Revoke new I/O immediately; already claimed ATT work may reach the peer.
 * The BLE host completes radio teardown asynchronously. */
void dx32_bridge_stop(void);

/* One-shot secure pairing notice; consume and show only at physical USB.
 * A false result leaves *passkey untouched. Do not send to the byte stream. */
bool dx32_bridge_take_passkey(uint32_t *passkey);

/* Task context only; one route owns start/stop and one reader and writer may
 * coexist. Read returns available bytes, 0 for timeout, or negative errno.
 * Write returns a positive prefix of at most 20 bytes; advance by that count.
 * It waits for the ATT response if available. With WRITE_NO_RSP only, a
 * paced command is followed by a CCCD read on the same bearer. This barrier
 * prevents bulk queuing; its response is not proof of module/UART delivery.
 * An unreadable CCCD fails closed. Commands are never retried on ambiguity.
 * Both cap a wait at 5 s. Zero-time writes never submit (-EAGAIN); timeout
 * after submission closes the stream, since delivery may have occurred.
 * After any disconnect/error do not carry a pending suffix into a new session. */
int dx32_bridge_read(uint8_t *data, size_t len, uint32_t timeout_ms);
int dx32_bridge_write(const uint8_t *data, size_t len, uint32_t timeout_ms);

/* A route that outlives a BLE connection (e.g. an accepted socket) must
 * capture its session token before relaying. Zero means not ready. A stale
 * or zero token cannot read, send to, or stop another session. */
uintptr_t dx32_bridge_session(void);
int dx32_bridge_read_for(uintptr_t session, uint8_t *data, size_t len, uint32_t timeout_ms);
int dx32_bridge_write_for(uintptr_t session, const uint8_t *data, size_t len, uint32_t timeout_ms);
void dx32_bridge_stop_for(uintptr_t session);

#endif
