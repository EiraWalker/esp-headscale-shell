/* SPDX-License-Identifier: Apache-2.0 */
#include <errno.h>
#include <string.h>
#include <zephyr/bluetooth/bluetooth.h>
#include <zephyr/bluetooth/conn.h>
#include <zephyr/bluetooth/gatt.h>
#include <zephyr/bluetooth/hci.h>
#include <zephyr/kernel.h>
#include <zephyr/shell/shell_uart.h>
#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/ring_buffer.h>

#include "board_ble_shell.h"

#define PAIR_WINDOW_MS 60000
#define CHUNK_SIZE 20
#define INDICATE_TIMEOUT K_SECONDS(2)
#define SHELL_UUID(member) BT_UUID_128_ENCODE(0xf47a0000U + (member), 0x9a68, 0x43a9, \
					     0xb55c, 0x1498452a18e9ULL)
#define TX_VALUE_ATTR 4

/* Spec Vol 3, Part H: these are the peer IO capabilities with passkey input. */
#define SMP_IO_KEYBOARD_ONLY 0x02
#define SMP_IO_KEYBOARD_DISPLAY 0x04
#define SMP_AUTH_SC BIT(3)

BUILD_ASSERT(CONFIG_BT_MAX_CONN == 1);
BUILD_ASSERT(IS_ENABLED(CONFIG_BT_SMP_SC_ONLY) && IS_ENABLED(CONFIG_BT_BONDING_REQUIRED));
BUILD_ASSERT(!IS_ENABLED(CONFIG_BT_SETTINGS) && !IS_ENABLED(CONFIG_BT_USE_DEBUG_KEYS));
BUILD_ASSERT(IS_ENABLED(CONFIG_SHELL_AUTOSTART));

enum ble_phase { BLE_IDLE, BLE_ARMING, BLE_ADVERTISING, BLE_PAIRING, BLE_STARTED, BLE_CLOSING };

/* The session worker owns advertising, the connection reference and shell lifetime.
 * Bluetooth callbacks and the shell transport communicate through this lock and
 * bounded queues. No blocking Bluetooth or shell call is made holding the lock.
 */
static struct {
	struct k_spinlock lock;
	enum ble_phase phase;
	struct bt_conn *conn;
	int64_t deadline;
	unsigned int passkey;
	bool pairing_accepted, passkey_seen, passkey_pending, bonded, subscribed, disconnected;
	bool tx_pending;
	int tx_result;
	struct bt_gatt_indicate_params indication;
	uint8_t indication_bytes[CHUNK_SIZE];
} ble;
static K_SEM_DEFINE(changed, 0, 1);
static K_SEM_DEFINE(tx_done, 0, 1);
static uint8_t rx_storage[512];
static struct ring_buf rx_queue = RING_BUF_INIT(rx_storage, sizeof(rx_storage));

static const struct bt_data advertising_data[] = {
	/* The application deadline is authoritative; limited discovery has its own 30s timer. */
	BT_DATA_BYTES(BT_DATA_FLAGS, BT_LE_AD_GENERAL | BT_LE_AD_NO_BREDR),
	BT_DATA_BYTES(BT_DATA_UUID128_ALL, SHELL_UUID(1)),
};
static const struct bt_data scan_response[] = {
	BT_DATA(BT_DATA_NAME_COMPLETE, CONFIG_BT_DEVICE_NAME, sizeof(CONFIG_BT_DEVICE_NAME) - 1),
};

static bool window_open(void)
{
	return k_uptime_get() < ble.deadline;
}

static bool pairing_window(struct bt_conn *conn)
{
	return ble.conn == conn && ble.phase == BLE_PAIRING && window_open();
}

static bool authorized(struct bt_conn *conn)
{
	/* Encryption can precede the final SMP key distribution. Require both. */
	return conn && ble.conn == conn && ble.bonded &&
	       (pairing_window(conn) || ble.phase == BLE_STARTED) &&
	       bt_conn_get_security(conn) == BT_SECURITY_L4;
}

static bool streaming(struct bt_conn *conn)
{
	return ble.phase == BLE_STARTED && ble.subscribed && authorized(conn);
}

static void close_session(void)
{
	ble.phase = BLE_CLOSING;
	k_sem_give(&changed);
}

static ssize_t write_request_error(uint16_t offset, uint8_t flags)
{
	if (flags) {
		return BT_GATT_ERR(BT_ATT_ERR_WRITE_NOT_PERMITTED);
	}
	return offset ? BT_GATT_ERR(BT_ATT_ERR_INVALID_OFFSET) : 0;
}

static ssize_t read_ccc(struct bt_conn *conn, const struct bt_gatt_attr *attr, void *buf,
			uint16_t len, uint16_t offset)
{
	uint16_t value = 0;
	bool allowed = false;

	K_SPINLOCK(&ble.lock) {
		if (authorized(conn)) {
			value = sys_cpu_to_le16(ble.subscribed ? BT_GATT_CCC_INDICATE : 0);
			allowed = true;
		}
	}
	return allowed ? bt_gatt_attr_read(conn, attr, buf, len, offset, &value, sizeof(value)) :
			 BT_GATT_ERR(BT_ATT_ERR_AUTHORIZATION);
}

static ssize_t write_ccc(struct bt_conn *conn, const struct bt_gatt_attr *attr, const void *buf,
			 uint16_t len, uint16_t offset, uint8_t flags)
{
	ssize_t result = write_request_error(offset, flags);
	uint16_t value;

	if (result) {
		return result;
	}
	if (len != sizeof(value)) {
		return BT_GATT_ERR(BT_ATT_ERR_INVALID_ATTRIBUTE_LEN);
	}
	value = sys_get_le16(buf);
	if (value && value != BT_GATT_CCC_INDICATE) {
		return BT_GATT_ERR(BT_ATT_ERR_VALUE_NOT_ALLOWED);
	}
	result = BT_GATT_ERR(BT_ATT_ERR_AUTHORIZATION);
	K_SPINLOCK(&ble.lock) {
		if (authorized(conn)) {
			ble.subscribed = value == BT_GATT_CCC_INDICATE;
			if (!ble.subscribed && ble.phase == BLE_STARTED) {
				close_session();
			}
			result = len;
		}
	}
	return result;
}

static ssize_t write_start(struct bt_conn *conn, const struct bt_gatt_attr *attr, const void *buf,
			   uint16_t len, uint16_t offset, uint8_t flags)
{
	ssize_t result = write_request_error(offset, flags);

	if (result) {
		return result;
	}
	if (len != 1) {
		return BT_GATT_ERR(BT_ATT_ERR_INVALID_ATTRIBUTE_LEN);
	}
	if (*(const uint8_t *)buf != 0x01) {
		return BT_GATT_ERR(BT_ATT_ERR_VALUE_NOT_ALLOWED);
	}
	result = BT_GATT_ERR(BT_ATT_ERR_AUTHORIZATION);
	K_SPINLOCK(&ble.lock) {
		if (authorized(conn) && pairing_window(conn)) {
			if (ble.subscribed) {
				ble.phase = BLE_STARTED;
				k_sem_give(&changed);
				result = len;
			} else {
				result = BT_GATT_ERR(BT_ATT_ERR_CCC_IMPROPER_CONF);
			}
		}
	}
	return result;
}

static ssize_t write_rx(struct bt_conn *conn, const struct bt_gatt_attr *attr, const void *buf,
			uint16_t len, uint16_t offset, uint8_t flags)
{
	ssize_t result = write_request_error(offset, flags);

	if (result) {
		return result;
	}
	if (len == 0 || len > CHUNK_SIZE) {
		return BT_GATT_ERR(BT_ATT_ERR_INVALID_ATTRIBUTE_LEN);
	}
	result = BT_GATT_ERR(BT_ATT_ERR_AUTHORIZATION);
	K_SPINLOCK(&ble.lock) {
		if (streaming(conn)) {
			if (ring_buf_space_get(&rx_queue) < len) {
				close_session();
				result = BT_GATT_ERR(BT_ATT_ERR_INSUFFICIENT_RESOURCES);
			} else {
				ring_buf_put(&rx_queue, buf, len);
				k_sem_give(&changed);
				result = len;
			}
		}
	}
	return result;
}

/* Wire contract shared with the Android bridge: request/response RX and START,
 * confirmed TX indications, and no payload framing beyond the 20-byte limit.
 * Declarations remain discoverable before SMP; all value access is protected.
 * Custom CCC state belongs to this connection only; it is never restored.
 */
BT_GATT_SERVICE_DEFINE(board_ble_service,
	BT_GATT_PRIMARY_SERVICE(BT_UUID_DECLARE_128(SHELL_UUID(1))),
	BT_GATT_CHARACTERISTIC(BT_UUID_DECLARE_128(SHELL_UUID(2)), BT_GATT_CHRC_WRITE,
			       BT_GATT_PERM_WRITE_LESC, NULL, write_rx, NULL),
	BT_GATT_CHARACTERISTIC(BT_UUID_DECLARE_128(SHELL_UUID(3)), BT_GATT_CHRC_INDICATE,
			       BT_GATT_PERM_READ_LESC, NULL, NULL, NULL),
	BT_GATT_DESCRIPTOR(BT_UUID_GATT_CCC, BT_GATT_PERM_READ_LESC | BT_GATT_PERM_WRITE_LESC,
			   read_ccc, write_ccc, NULL),
	BT_GATT_CHARACTERISTIC(BT_UUID_DECLARE_128(SHELL_UUID(4)), BT_GATT_CHRC_WRITE,
			       BT_GATT_PERM_WRITE_LESC, NULL, write_start, NULL)
);

static void connected(struct bt_conn *conn, uint8_t err)
{
	bool accepted = false;

	K_SPINLOCK(&ble.lock) {
		if (!err) {
			ble.conn = bt_conn_ref(conn);
			accepted = ble.phase == BLE_ADVERTISING && window_open();
		}
		if (accepted) {
			ble.phase = BLE_PAIRING;
		} else {
			close_session();
		}
	}
	if (accepted && bt_conn_set_security(conn, BT_SECURITY_L4)) {
		K_SPINLOCK(&ble.lock) {
			close_session();
		}
	}
}

static void disconnected(struct bt_conn *conn, uint8_t reason)
{
	K_SPINLOCK(&ble.lock) {
		if (ble.conn == conn) {
			ble.disconnected = true;
			close_session();
		}
	}
}

static void security_changed(struct bt_conn *conn, bt_security_t level, enum bt_security_err err)
{
	K_SPINLOCK(&ble.lock) {
		if (ble.conn == conn && (err || level != BT_SECURITY_L4)) {
			close_session();
		}
	}
}

BT_CONN_CB_DEFINE(board_ble_conn_callbacks) = {
	.connected = connected,
	.disconnected = disconnected,
	.security_changed = security_changed,
};

static enum bt_security_err pairing_accept(struct bt_conn *conn,
					   const struct bt_conn_pairing_feat *const feat)
{
	enum bt_security_err result = BT_SECURITY_ERR_PAIR_NOT_ALLOWED;

	if (!(feat->auth_req & SMP_AUTH_SC) ||
	    (feat->io_capability != SMP_IO_KEYBOARD_ONLY &&
	     feat->io_capability != SMP_IO_KEYBOARD_DISPLAY)) {
		return BT_SECURITY_ERR_AUTH_REQUIREMENT;
	}
	K_SPINLOCK(&ble.lock) {
		if (pairing_window(conn) && !ble.pairing_accepted) {
			ble.pairing_accepted = true;
			result = BT_SECURITY_ERR_SUCCESS;
		}
	}
	return result;
}

static void passkey_display(struct bt_conn *conn, unsigned int passkey)
{
	K_SPINLOCK(&ble.lock) {
		if (pairing_window(conn) && ble.pairing_accepted) {
			ble.passkey = passkey;
			ble.passkey_seen = true;
			ble.passkey_pending = true;
			k_sem_give(&changed);
		}
	}
}

static void pairing_cancel(struct bt_conn *conn)
{
	K_SPINLOCK(&ble.lock) {
		if (ble.conn == conn) {
			close_session();
		}
	}
}

static void pairing_failed(struct bt_conn *conn, enum bt_security_err reason)
{
	pairing_cancel(conn);
}

static void pairing_complete(struct bt_conn *conn, bool bonded)
{
	K_SPINLOCK(&ble.lock) {
		if (ble.conn == conn) {
			if (pairing_window(conn) && bonded && ble.pairing_accepted && ble.passkey_seen) {
				ble.bonded = true;
			} else {
				close_session();
			}
		}
	}
}

static const struct bt_conn_auth_cb auth_callbacks = {
	.pairing_accept = pairing_accept,
	.passkey_display = passkey_display,
	.cancel = pairing_cancel,
};

static struct bt_conn_auth_info_cb auth_info_callbacks = {
	.pairing_complete = pairing_complete,
	.pairing_failed = pairing_failed,
};

static void finish_tx(int result)
{
	K_SPINLOCK(&ble.lock) {
		ble.tx_result = result;
		ble.tx_pending = false;
		k_sem_give(&tx_done);
		if (ble.phase == BLE_CLOSING) {
			k_sem_give(&changed);
		}
	}
}

static void indication_response(struct bt_conn *conn, struct bt_gatt_indicate_params *params,
				uint8_t err)
{
	/* Zephyr still owns params in this callback; wait for destroy before reuse. */
	K_SPINLOCK(&ble.lock) {
		ble.tx_result = err ? -EIO : 0;
	}
}

static void indication_destroy(struct bt_gatt_indicate_params *params)
{
	int result;

	K_SPINLOCK(&ble.lock) {
		result = ble.tx_result;
	}
	finish_tx(result);
}

static void send_indication(struct k_work *work)
{
	struct bt_conn *conn = NULL;
	int err;

	K_SPINLOCK(&ble.lock) {
		if (streaming(ble.conn)) {
			conn = ble.conn;
		}
	}
	/* System work queue context makes Zephyr's ATT request allocation nonblocking.
	 * tx_pending keeps the connection and params alive until destroy or send failure.
	 */
	err = conn ? bt_gatt_indicate(conn, &ble.indication) : -ENOTCONN;
	if (err) {
		finish_tx(err);
	}
}
static K_WORK_DEFINE(indicate_work, send_indication);

/* This buffer and notification hook are owned by the BLE shell thread until join. */
static struct {
	shell_transport_handler_t notify;
	uint8_t tx[CHUNK_SIZE];
	size_t tx_len;
} terminal;

static bool flush_output(void)
{
	bool pending = false;
	int err = -ENOTCONN;

	if (!terminal.tx_len) {
		return true;
	}
	k_sem_reset(&tx_done);
	K_SPINLOCK(&ble.lock) {
		if (streaming(ble.conn)) {
			pending = true;
			ble.tx_pending = true;
			ble.tx_result = -EIO;
			memcpy(ble.indication_bytes, terminal.tx, terminal.tx_len);
			ble.indication = (struct bt_gatt_indicate_params) {
				.attr = &board_ble_service.attrs[TX_VALUE_ATTR],
				.func = indication_response,
				.destroy = indication_destroy,
				.data = ble.indication_bytes,
				.len = terminal.tx_len,
			};
		}
	}
	terminal.tx_len = 0;
	if (pending) {
		err = k_work_submit(&indicate_work);
		if (err < 0) {
			finish_tx(err);
		} else {
			err = k_sem_take(&tx_done, INDICATE_TIMEOUT);
		}
	}
	K_SPINLOCK(&ble.lock) {
		if (err || ble.tx_result || !streaming(ble.conn)) {
			close_session();
			err = -EIO;
		}
	}
	return !err;
}

static int transport_init(const struct shell_transport *transport, const void *config,
			  shell_transport_handler_t handler, void *context)
{
	terminal.notify = handler;
	return 0;
}

static int transport_uninit(const struct shell_transport *transport)
{
	return 0;
}

static int transport_enable(const struct shell_transport *transport, bool blocking_tx)
{
	return blocking_tx ? -ENOTSUP : 0;
}

static int transport_write(const struct shell_transport *transport, const void *buf, size_t len,
			   size_t *count)
{
	const uint8_t *bytes = buf;

	/* Zephyr requires successful writes. Upon failure the transport closes the
	 * link, rather than silently dropping output and continuing the byte stream.
	 */
	*count = len;
	while (len) {
		size_t n = MIN(len, sizeof(terminal.tx) - terminal.tx_len);

		memcpy(terminal.tx + terminal.tx_len, bytes, n);
		terminal.tx_len += n;
		bytes += n;
		len -= n;
		if (terminal.tx_len == sizeof(terminal.tx) && !flush_output()) {
			break;
		}
	}
	return 0;
}

static int transport_read(const struct shell_transport *transport, void *buf, size_t len,
			  size_t *count);

static void transport_update(const struct shell_transport *transport)
{
	flush_output();
}

static const struct shell_transport_api ble_terminal_api = {
	.init = transport_init,
	.uninit = transport_uninit,
	.enable = transport_enable,
	.write = transport_write,
	.read = transport_read,
	.update = transport_update,
};
static const struct shell_transport ble_terminal_iface = { .api = &ble_terminal_api };
SHELL_DEFINE(shell_ble, CONFIG_SHELL_PROMPT_UART, &ble_terminal_iface, 0, 0, SHELL_FLAG_OLF_CRLF);

static int transport_read(const struct shell_transport *transport, void *buf, size_t len,
			  size_t *count)
{
	*count = 0;
	/* shell_start flushes its backend before the prompt. Early post-START input
	 * still belongs to this session; keep it queued for the active editor.
	 */
	if (shell_ready(&shell_ble)) {
		K_SPINLOCK(&ble.lock) {
			if (streaming(ble.conn)) {
				*count = ring_buf_get(&rx_queue, buf, len);
			}
		}
		if (!*count) {
			/* Also sends the VT100 resize request before waiting for the reply. */
			flush_output();
		}
	}
	return 0;
}

int board_ble_arm(const struct shell *sh, size_t argc, char **argv)
{
	bool accepted = false;

	if (sh != shell_backend_uart_get_ptr()) {
		shell_error(sh, "BLE pairing requires native USB");
		return -EPERM;
	}
	K_SPINLOCK(&ble.lock) {
		if (ble.phase == BLE_IDLE) {
			ble.phase = BLE_ARMING;
			accepted = true;
		}
	}
	if (!accepted) {
		shell_error(sh, "BLE window or session already active (or closing)");
		return -EBUSY;
	}
	shell_print(sh, "BLE arming; wait for the ready message");
	k_sem_give(&changed);
	return 0;
}

static int prepare_radio(void)
{
	static bool ready;
	int err;

	if (!ready) {
		err = bt_enable(NULL);
		if (err) {
			return err;
		}
		err = bt_conn_auth_cb_register(&auth_callbacks);
		if (!err) {
			err = bt_conn_auth_info_cb_register(&auth_info_callbacks);
		}
		if (err) {
			return err;
		}
		ready = true;
	}
	/* Never accept a cached key in a newly armed window. Android may keep its
	 * copy of the previous bond; its user must forget the device before rearming.
	 */
	return bt_unpair(BT_ID_DEFAULT, NULL);
}

static void clear_session(struct bt_conn *conn)
{
	/* The shell has joined and no indication is live. A late connection event
	 * from the prior advertisement still has to be disconnected, not erased.
	 */
	K_SPINLOCK(&ble.lock) {
		if (ble.conn != conn) {
			K_SPINLOCK_BREAK;
		}
		memset(&terminal, 0, sizeof(terminal));
		ring_buf_reset(&rx_queue);
		memset(rx_storage, 0, sizeof(rx_storage));
		memset(ble.indication_bytes, 0, sizeof(ble.indication_bytes));
		ble.conn = NULL;
		ble.pairing_accepted = false;
		ble.passkey_seen = false;
		ble.passkey_pending = false;
		ble.passkey = 0;
		ble.bonded = false;
		ble.subscribed = false;
		ble.disconnected = false;
		ble.phase = BLE_IDLE;
	}
}

static void session_worker(void *a, void *b, void *c)
{
	const struct shell *usb = shell_backend_uart_get_ptr();
	static const struct shell_backend_config_flags flags = SHELL_DEFAULT_BACKEND_CONFIG_FLAGS;
	bool advertised = false, shell_running = false, disconnect_sent = false;
	bool bond_forgotten = false;

	for (;;) {
		struct bt_conn *conn;
		enum ble_phase phase;
		int64_t deadline;
		unsigned int passkey = 1000000;
		bool disconnected_now, pending;
		k_timeout_t wait = K_FOREVER;
		int err;

		K_SPINLOCK(&ble.lock) {
			if ((ble.phase == BLE_ADVERTISING || ble.phase == BLE_PAIRING) &&
			    !window_open()) {
				close_session();
			}
			phase = ble.phase;
			conn = ble.conn;
			deadline = ble.deadline;
			disconnected_now = ble.disconnected;
			pending = ble.tx_pending;
			if (phase == BLE_PAIRING && ble.passkey_pending) {
				passkey = ble.passkey;
				ble.passkey = 0;
				ble.passkey_pending = false;
			}
		}
		if (passkey < 1000000) {
			/* Do not use printk, LOG_* or a broadcast shell backend for the SMP secret. */
			shell_print(usb, "BLE passkey: %06u", passkey);
		}
		switch (phase) {
		case BLE_ARMING: {
			/* Print the actual on-air address, not just a shared board name. */
			char address[BT_ADDR_STR_LEN];
			bt_addr_le_t identity;
			size_t identities = 1;
			const struct bt_le_adv_param *parameters = BT_LE_ADV_PARAM(
				BT_LE_ADV_OPT_CONN | BT_LE_ADV_OPT_USE_IDENTITY,
				BT_GAP_ADV_FAST_INT_MIN_2, BT_GAP_ADV_FAST_INT_MAX_2, NULL);

			err = prepare_radio();
			if (!err) {
				bt_id_get(&identity, &identities);
				if (identities != 1 || bt_addr_eq(&identity.a, &(bt_addr_t){ 0 })) {
					err = -EADDRNOTAVAIL;
				} else {
					bt_addr_to_str(&identity.a, address, sizeof(address));
				}
			}
			if (!err) {
				K_SPINLOCK(&ble.lock) {
					if (ble.phase == BLE_ARMING) {
						ble.deadline = k_uptime_get() + PAIR_WINDOW_MS;
						ble.phase = BLE_ADVERTISING;
						advertised = true;
					}
				}
				if (!advertised) {
					continue;
				}
				err = bt_le_adv_start(parameters, advertising_data,
						      ARRAY_SIZE(advertising_data), scan_response,
						      ARRAY_SIZE(scan_response));
			}
			if (err) {
				K_SPINLOCK(&ble.lock) {
					close_session();
				}
				shell_error(usb, "BLE arm failed (%d); retry with board ble", err);
			} else {
				shell_print(usb, "BLE ready for 60 seconds; select %s (%s) in USB Serial Bridge",
					    address, CONFIG_BT_DEVICE_NAME);
			}
			continue;
		}
		case BLE_ADVERTISING:
		case BLE_PAIRING:
			wait = K_MSEC(MAX(0, deadline - k_uptime_get()));
			break;
		case BLE_STARTED:
			if (!shell_running) {
				err = shell_init(&shell_ble, NULL, flags, false, 0);
				if (err) {
					K_SPINLOCK(&ble.lock) {
						close_session();
					}
					break;
				}
				shell_running = true;
			}
			terminal.notify(SHELL_TRANSPORT_EVT_RX_RDY, (void *)&shell_ble);
			break;
		case BLE_CLOSING:
			if (advertised) {
				if (bt_le_adv_stop()) {
					wait = K_MSEC(200);
					break;
				}
				advertised = false;
				/* Connection callbacks may have run during the HCI command. */
				continue;
			}
			if (conn && !disconnected_now && !disconnect_sent) {
				err = bt_conn_disconnect(conn, BT_HCI_ERR_REMOTE_USER_TERM_CONN);
				disconnect_sent = !err;
				if (err) {
					wait = K_MSEC(200);
				}
			}
			if (conn && !disconnected_now) {
				break;
			}
			if (conn && !bond_forgotten) {
				/* SMP teardown precedes .disconnected; don't retain the key while
				 * waiting for the editor or a late indication callback to exit.
				 */
				if (bt_unpair(BT_ID_DEFAULT, NULL)) {
					wait = K_MSEC(200);
					break;
				}
				bond_forgotten = true;
			}
			if (shell_running) {
				shell_uninit(&shell_ble, NULL);
				k_thread_join(shell_ble.thread, K_FOREVER);
				shell_running = false;
				continue;
			}
			if (!pending) {
				disconnect_sent = false;
				bond_forgotten = false;
				clear_session(conn);
				if (conn) {
					bt_conn_unref(conn);
				}
			}
			break;
		case BLE_IDLE:
			break;
		}
		k_sem_take(&changed, wait);
	}
}
K_THREAD_DEFINE(ble_session_worker, 4096, session_worker, NULL, NULL, NULL, 7, 0, 0);
