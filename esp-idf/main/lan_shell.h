/* SPDX-License-Identifier: Apache-2.0 */
#ifndef LAN_SHELL_H
#define LAN_SHELL_H

#include <stdbool.h>
#include <stdint.h>

/* Call from one supervisor. Copy the 32-byte TLS PSK to RAM. NULL revokes
 * it and ends any session. The worker uses the global shared board console.
 */
void lan_shell_configure(const uint8_t psk[32]);
/* Host byte order; pass zero on loss of the STA address. The worker will bind
 * only if the default Wi-Fi STA is up and owns this address. Return true
 * only once the worker has successfully bound/listened for this request.
 * On false, poll by repeating the update; this also retries allocation.
 */
bool lan_shell_update(uint32_t sta_host_ip);

/* Ctrl+] is handled by the terminal client; the server sees it disconnect.
 * The Zephyr editor's VT100 `resize` query and `:winsize` are not implemented.
 */
#endif /* LAN_SHELL_H */
