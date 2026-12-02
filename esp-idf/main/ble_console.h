/* SPDX-License-Identifier: Apache-2.0 */
#ifndef BLE_CONSOLE_H
#define BLE_CONSOLE_H

#include <stdbool.h>

/* Call once at boot, after the application initializes NVS and the shell. */
void ble_console_init(void);

/* Call only from the application’s physical USB command hook. Returns 0 for
 * queued, -EAGAIN until the host syncs, or -EBUSY if a window/session exists. */
int ble_console_arm(void);

/* Shared single-link arbitration. The idle query is advisory; the BLE
 * central must acquire before starting a scan/connect, and release only after
 * its final GAP procedure and link have ended. Acquire returns the same errors
 * as arm. These functions do not change SMP settings or start GAP procedures. */
bool ble_console_radio_idle(void);
int ble_console_radio_acquire(void);
void ble_console_radio_release(void);

#endif /* BLE_CONSOLE_H */
