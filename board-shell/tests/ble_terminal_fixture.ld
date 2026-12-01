/* SPDX-License-Identifier: Apache-2.0 */
#include <zephyr/linker/iterable_sections.h>

/* CONFIG_BT_CONN is off; keep its static callback registrations explicitly.
 * The standard Zephyr linker script already keeps the static GATT services.
 */
ITERABLE_SECTION_ROM(bt_conn_cb, Z_LINK_ITERABLE_SUBALIGN)
