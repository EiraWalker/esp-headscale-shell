/* SPDX-License-Identifier: Apache-2.0 */
#include <errno.h>
#include <string.h>
#include <zephyr/bluetooth/bluetooth.h>
#include <zephyr/bluetooth/conn.h>
#include <zephyr/bluetooth/gatt.h>
#include <zephyr/bluetooth/hci.h>
#include <zephyr/kernel.h>
#include <zephyr/shell/shell_dummy.h>
#include <zephyr/shell/shell_uart.h>
#include <zephyr/sys/atomic.h>

#define ATT(err) BT_GATT_ERR(BT_ATT_ERR_##err)
#define REQUIRE(expr) __ASSERT((expr), "%s", #expr)
#define WAIT K_SECONDS(1)
#define PROMPT "zephyr> "
#define FIRST_PROMPT "\r\n" PROMPT
#define TEST_PASSKEY 420137U
#define TEST_PASSKEY_TEXT "420137"

/* The fake peer calls registered callbacks exactly as the Bluetooth host would.
 * Nothing reads or writes the board application's private session/editor state.
 */
struct bt_conn {
	atomic_t security;
};
static struct bt_conn peer, stranger;
static const struct bt_conn_cb *conn_cb;
static const struct bt_conn_auth_cb *auth_cb;
static const struct bt_conn_auth_info_cb *auth_info;
static const struct bt_gatt_attr *rx, *tx, *ccc, *start;
static const struct shell *usb;
static atomic_t refs, linked, advertising, unpairs, local_disconnects, indication_live;
static unsigned int starts;
static K_SEM_DEFINE(advertisement, 0, 1);
K_MSGQ_DEFINE(indications, sizeof(struct bt_gatt_indicate_params *), 1, sizeof(void *));

static const uint8_t shell_uuids[][16] = {
	{0xe9, 0x18, 0x2a, 0x45, 0x98, 0x14, 0x5c, 0xb5, 0xa9, 0x43, 0x68, 0x9a, 1, 0, 0x7a, 0xf4},
	{0xe9, 0x18, 0x2a, 0x45, 0x98, 0x14, 0x5c, 0xb5, 0xa9, 0x43, 0x68, 0x9a, 2, 0, 0x7a, 0xf4},
	{0xe9, 0x18, 0x2a, 0x45, 0x98, 0x14, 0x5c, 0xb5, 0xa9, 0x43, 0x68, 0x9a, 3, 0, 0x7a, 0xf4},
	{0xe9, 0x18, 0x2a, 0x45, 0x98, 0x14, 0x5c, 0xb5, 0xa9, 0x43, 0x68, 0x9a, 4, 0, 0x7a, 0xf4},
};

static bool uuid128_is(const struct bt_uuid *uuid, size_t index)
{
	return uuid->type == BT_UUID_TYPE_128 &&
	       memcmp(BT_UUID_128(uuid)->val, shell_uuids[index], 16) == 0;
}

static bool uuid16_is(const struct bt_uuid *uuid, uint16_t uuid16)
{
	return uuid->type == BT_UUID_TYPE_16 && BT_UUID_16(uuid)->val == uuid16;
}

static void discover_service(void)
{
	const struct bt_gatt_service_static *service = NULL;
	const struct bt_gatt_attr *a;
	static const uint8_t properties[] = { BT_GATT_CHRC_WRITE, BT_GATT_CHRC_INDICATE,
					      BT_GATT_CHRC_WRITE };
	static const unsigned int declarations[] = { 1, 3, 6 };

	STRUCT_SECTION_FOREACH(bt_conn_cb, callbacks) {
		REQUIRE(!conn_cb);
		conn_cb = callbacks;
	}
	REQUIRE(conn_cb && conn_cb->connected && conn_cb->disconnected && conn_cb->security_changed);
	STRUCT_SECTION_FOREACH(bt_gatt_service_static, found) {
		REQUIRE(!service);
		service = found;
	}
	REQUIRE(service && service->attr_count == 8);
	a = service->attrs;
	REQUIRE(uuid16_is(a[0].uuid, 0x2800) && a[0].perm == BT_GATT_PERM_READ);
	REQUIRE(a[0].read == bt_gatt_attr_read_service && !a[0].write);
	REQUIRE(uuid128_is(a[0].user_data, 0));
	for (size_t i = 0; i < ARRAY_SIZE(declarations); ++i) {
		unsigned int n = declarations[i];
		const struct bt_gatt_chrc *chrc = a[n].user_data;

		REQUIRE(uuid16_is(a[n].uuid, 0x2803) && a[n].perm == BT_GATT_PERM_READ);
		REQUIRE(a[n].read == bt_gatt_attr_read_chrc && !a[n].write);
		REQUIRE(uuid128_is(chrc->uuid, i + 1) && uuid128_is(a[n + 1].uuid, i + 1));
		REQUIRE(chrc->properties == properties[i]);
	}
	rx = &a[2];
	tx = &a[4];
	ccc = &a[5];
	start = &a[7];
	REQUIRE(rx->write && !rx->read && rx->perm == BT_GATT_PERM_WRITE_LESC);
	REQUIRE(!tx->write && !tx->read && tx->perm == BT_GATT_PERM_READ_LESC);
	REQUIRE(start->write && !start->read && start->perm == BT_GATT_PERM_WRITE_LESC);
	REQUIRE(uuid16_is(ccc->uuid, 0x2902) && ccc->read && ccc->write);
	REQUIRE(ccc->perm == (BT_GATT_PERM_READ_LESC | BT_GATT_PERM_WRITE_LESC));
}

int bt_enable(bt_ready_cb_t cb)
{
	REQUIRE(!cb && !auth_cb);
	return 0;
}

int bt_conn_auth_cb_register(const struct bt_conn_auth_cb *cb)
{
	REQUIRE(!auth_cb && cb && cb->pairing_accept && cb->passkey_display && cb->cancel);
	auth_cb = cb;
	return 0;
}

int bt_conn_auth_info_cb_register(struct bt_conn_auth_info_cb *cb)
{
	REQUIRE(!auth_info && cb && cb->pairing_complete && cb->pairing_failed);
	auth_info = cb;
	return 0;
}

int bt_unpair(uint8_t id, const bt_addr_le_t *addr)
{
	REQUIRE(id == BT_ID_DEFAULT && !addr && !atomic_get(&linked));
	atomic_inc(&unpairs);
	return 0;
}

void bt_id_get(bt_addr_le_t *addresses, size_t *count)
{
	REQUIRE(*count == 1);
	*addresses = (bt_addr_le_t){ .type = BT_ADDR_LE_PUBLIC,
		.a = { .val = { 0xe5, 0xd4, 0xc3, 0xb2, 0xa1, 0x02 } } };
}

int bt_le_adv_start(const struct bt_le_adv_param *param, const struct bt_data *ad, size_t ad_len,
		    const struct bt_data *sd, size_t sd_len)
{
	static const char name[] = "Zephyr Shell";

	REQUIRE(auth_cb && auth_info && atomic_get(&unpairs) > starts);
	REQUIRE(param->id == BT_ID_DEFAULT);
	REQUIRE((param->options & (BT_LE_ADV_OPT_CONN | BT_LE_ADV_OPT_USE_IDENTITY)) ==
		(BT_LE_ADV_OPT_CONN | BT_LE_ADV_OPT_USE_IDENTITY));
	REQUIRE(ad_len == 2 && ad[0].type == BT_DATA_FLAGS && ad[0].data_len == 1);
	REQUIRE(ad[0].data[0] == (BT_LE_AD_GENERAL | BT_LE_AD_NO_BREDR));
	REQUIRE(ad[1].type == BT_DATA_UUID128_ALL && ad[1].data_len == 16);
	REQUIRE(memcmp(ad[1].data, shell_uuids[0], 16) == 0);
	REQUIRE(sd_len == 1 && sd[0].type == BT_DATA_NAME_COMPLETE);
	REQUIRE(sd[0].data_len == sizeof(name) - 1 && memcmp(sd[0].data, name, sizeof(name) - 1) == 0);
	REQUIRE(atomic_cas(&advertising, 0, 1));
	starts++;
	k_sem_give(&advertisement);
	return 0;
}

int bt_le_adv_stop(void)
{
	atomic_clear(&advertising);
	return 0;
}

struct bt_conn *bt_conn_ref(struct bt_conn *conn)
{
	REQUIRE(conn == &peer && atomic_inc(&refs) == 0);
	return conn;
}

void bt_conn_unref(struct bt_conn *conn)
{
	REQUIRE(conn == &peer && atomic_dec(&refs) == 1);
}

bt_security_t bt_conn_get_security(const struct bt_conn *conn)
{
	return atomic_get(&conn->security);
}

int bt_conn_set_security(struct bt_conn *conn, bt_security_t level)
{
	REQUIRE(conn == &peer && atomic_get(&linked) && level == BT_SECURITY_L4);
	return 0;
}

static void peer_disconnect(void)
{
	REQUIRE(atomic_cas(&linked, 1, 0));
	conn_cb->disconnected(&peer, BT_HCI_ERR_REMOTE_USER_TERM_CONN);
}

int bt_conn_disconnect(struct bt_conn *conn, uint8_t reason)
{
	REQUIRE(conn == &peer && reason == BT_HCI_ERR_REMOTE_USER_TERM_CONN);
	peer_disconnect();
	/* Publish only after the disconnected callback has run. */
	atomic_inc(&local_disconnects);
	return 0;
}

ssize_t bt_gatt_attr_read(struct bt_conn *conn, const struct bt_gatt_attr *attr, void *buf,
			 uint16_t len, uint16_t offset, const void *value, uint16_t value_len)
{
	if (offset > value_len) {
		return ATT(INVALID_OFFSET);
	}
	len = MIN(len, value_len - offset);
	memcpy(buf, (const uint8_t *)value + offset, len);
	return len;
}

/* Discovery above reads the static database directly, not a synthetic ATT packet. */
ssize_t bt_gatt_attr_read_service(struct bt_conn *conn, const struct bt_gatt_attr *attr, void *buf,
				 uint16_t len, uint16_t offset)
{
	return ATT(READ_NOT_PERMITTED);
}

ssize_t bt_gatt_attr_read_chrc(struct bt_conn *conn, const struct bt_gatt_attr *attr, void *buf,
			      uint16_t len, uint16_t offset)
{
	return ATT(READ_NOT_PERMITTED);
}

int bt_gatt_indicate(struct bt_conn *conn, struct bt_gatt_indicate_params *params)
{
	uint8_t subscribed[2];

	REQUIRE(conn == &peer && atomic_get(&linked));
	REQUIRE(params->attr == tx && params->len >= 1 && params->len <= 20);
	REQUIRE(params->func && params->destroy && params->data);
	REQUIRE(ccc->read(conn, ccc, subscribed, sizeof(subscribed), 0) == sizeof(subscribed));
	REQUIRE(subscribed[0] == 2 && subscribed[1] == 0);
	REQUIRE(atomic_cas(&indication_live, 0, 1));
	REQUIRE(k_msgq_put(&indications, &params, K_NO_WAIT) == 0);
	return 0;
}

static char stream[2048];
static size_t stream_len;
static unsigned int frames, full_frames;

static struct bt_gatt_indicate_params *receive_tx(void)
{
	struct bt_gatt_indicate_params *p;

	REQUIRE(k_msgq_get(&indications, &p, WAIT) == 0);
	REQUIRE(stream_len + p->len < sizeof(stream));
	memcpy(stream + stream_len, p->data, p->len);
	stream_len += p->len;
	stream[stream_len] = '\0';
	frames++;
	full_frames += (p->len == 20);
	return p;
}

static void quiet_tx(k_timeout_t timeout)
{
	struct bt_gatt_indicate_params *p;

	REQUIRE(k_msgq_get(&indications, &p, timeout) != 0);
}

static void release_tx(struct bt_gatt_indicate_params *p)
{
	REQUIRE(atomic_cas(&indication_live, 1, 0));
	p->destroy(p);
}

static void confirm_tx(struct bt_gatt_indicate_params *p)
{
	p->func(&peer, p, 0);
	release_tx(p);
}

static void receive_through(const char *suffix)
{
	size_t len = strlen(suffix);

	while (stream_len < len || memcmp(stream + stream_len - len, suffix, len) != 0) {
		confirm_tx(receive_tx());
	}
}

static ssize_t write_attr(const struct bt_gatt_attr *attr, const void *buf, uint16_t len)
{
	return attr->write(&peer, attr, buf, len, 0, 0);
}

static void send_rx(const char *bytes)
{
	size_t len = strlen(bytes);

	REQUIRE(len >= 1 && len <= 20 && write_attr(rx, bytes, len) == len);
}

static void expect_ccc(uint8_t value)
{
	uint8_t data[2] = {0xff, 0xff};

	REQUIRE(ccc->read(&peer, ccc, data, sizeof(data), 0) == sizeof(data));
	REQUIRE(data[0] == value && data[1] == 0);
}

static const uint8_t indicate[] = { 2, 0 }, disable[] = { 0, 0 }, start_byte = 1;

static void arm_and_connect(void)
{
	REQUIRE(!atomic_get(&refs) && !atomic_get(&linked) && !atomic_get(&advertising));
	REQUIRE(shell_ready(usb) && shell_execute_cmd(usb, "board ble") == 0);
	REQUIRE(k_sem_take(&advertisement, WAIT) == 0);
	REQUIRE(atomic_cas(&advertising, 1, 0)); /* Connectable advertising ends on link-up. */
	REQUIRE(atomic_cas(&linked, 0, 1));
	atomic_set(&peer.security, BT_SECURITY_L1);
	conn_cb->connected(&peer, 0);
	REQUIRE(atomic_get(&refs) == 1);
	stream_len = frames = full_frames = 0;
	stream[0] = '\0';
}

static void set_l4(void)
{
	atomic_set(&peer.security, BT_SECURITY_L4);
	conn_cb->security_changed(&peer, BT_SECURITY_L4, BT_SECURITY_ERR_SUCCESS);
}

static void pair(void)
{
	struct bt_conn_pairing_feat features = { .io_capability = 0x04, .auth_req = 0x0d };

	REQUIRE(auth_cb->pairing_accept(&peer, &features) == BT_SECURITY_ERR_SUCCESS);
	auth_cb->passkey_display(&peer, TEST_PASSKEY);
	set_l4();
	auth_info->pairing_complete(&peer, true);
	expect_ccc(0);
}

static void start_editor(void)
{
	REQUIRE(write_attr(ccc, indicate, sizeof(indicate)) == sizeof(indicate));
	REQUIRE(write_attr(start, &start_byte, 1) == 1);
}

static void wait_closed(atomic_val_t expected_unpairs)
{
	int64_t deadline = k_uptime_get() + 1000;

	while ((atomic_get(&refs) || atomic_get(&unpairs) != expected_unpairs) &&
	       k_uptime_get() < deadline) {
		k_sleep(K_MSEC(1));
	}
	REQUIRE(!atomic_get(&refs) && !atomic_get(&linked) && !atomic_get(&advertising));
	REQUIRE(!atomic_get(&indication_live) && atomic_get(&unpairs) == expected_unpairs);
}

static void test_gate(void)
{
	uint8_t buf[21] = {0};
	const uint8_t notify[] = {1, 0}, both[] = {3, 0}, reverse[] = {0, 2}, bad_start = 2;
	struct bt_conn_pairing_feat features = { .io_capability = 0x03, .auth_req = 0x0d };

	REQUIRE(shell_execute_cmd(shell_backend_dummy_get_ptr(), "board ble") == -EPERM);
	REQUIRE(write_attr(start, &start_byte, 1) == ATT(AUTHORIZATION));
	REQUIRE(k_sem_take(&advertisement, K_MSEC(30)) != 0 && !atomic_get(&unpairs));
	arm_and_connect();
	REQUIRE(shell_execute_cmd(usb, "board ble") == -EBUSY);
	REQUIRE(auth_cb->pairing_accept(&peer, &features) == BT_SECURITY_ERR_AUTH_REQUIREMENT);
	features.io_capability = 0x02;
	features.auth_req = 0x05;
	REQUIRE(auth_cb->pairing_accept(&peer, &features) == BT_SECURITY_ERR_AUTH_REQUIREMENT);
	REQUIRE(ccc->read(&peer, ccc, buf, 2, 0) == ATT(AUTHORIZATION));
	REQUIRE(write_attr(ccc, indicate, 2) == ATT(AUTHORIZATION));
	REQUIRE(write_attr(rx, "x", 1) == ATT(AUTHORIZATION));
	/* Even L4 from an old key cannot substitute for this window's passkey. */
	set_l4();
	REQUIRE(write_attr(start, &start_byte, 1) == ATT(AUTHORIZATION));
	REQUIRE(write_attr(ccc, indicate, 2) == ATT(AUTHORIZATION));
	features.auth_req = 0x0d;
	REQUIRE(auth_cb->pairing_accept(&peer, &features) == BT_SECURITY_ERR_SUCCESS);
	REQUIRE(auth_cb->pairing_accept(&peer, &features) == BT_SECURITY_ERR_PAIR_NOT_ALLOWED);
	REQUIRE(write_attr(ccc, indicate, 2) == ATT(AUTHORIZATION));
	auth_cb->passkey_display(&peer, TEST_PASSKEY);
	atomic_set(&peer.security, BT_SECURITY_L3);
	REQUIRE(write_attr(ccc, indicate, 2) == ATT(AUTHORIZATION));
	set_l4();
	REQUIRE(write_attr(ccc, indicate, 2) == ATT(AUTHORIZATION));
	REQUIRE(write_attr(start, &start_byte, 1) == ATT(AUTHORIZATION));
	auth_info->pairing_complete(&peer, true);
	REQUIRE(ccc->write(&stranger, ccc, indicate, 2, 0, 0) == ATT(AUTHORIZATION));
	expect_ccc(0);
	REQUIRE(write_attr(ccc, notify, 2) == ATT(VALUE_NOT_ALLOWED));
	REQUIRE(write_attr(ccc, both, 2) == ATT(VALUE_NOT_ALLOWED));
	REQUIRE(write_attr(ccc, reverse, 2) == ATT(VALUE_NOT_ALLOWED));
	REQUIRE(write_attr(ccc, indicate, 1) == ATT(INVALID_ATTRIBUTE_LEN));
	REQUIRE(ccc->write(&peer, ccc, indicate, 2, 1, 0) == ATT(INVALID_OFFSET));
	REQUIRE(ccc->write(&peer, ccc, indicate, 2, 0, BT_GATT_WRITE_FLAG_CMD) == ATT(WRITE_NOT_PERMITTED));
	REQUIRE(write_attr(start, &start_byte, 1) == ATT(CCC_IMPROPER_CONF));
	REQUIRE(write_attr(ccc, indicate, 2) == 2);
	expect_ccc(2);
	REQUIRE(write_attr(rx, "x", 1) == ATT(AUTHORIZATION));
	REQUIRE(write_attr(start, &bad_start, 1) == ATT(VALUE_NOT_ALLOWED));
	REQUIRE(write_attr(start, buf, 2) == ATT(INVALID_ATTRIBUTE_LEN));
	REQUIRE(write_attr(start, buf, 0) == ATT(INVALID_ATTRIBUTE_LEN));
	REQUIRE(start->write(&peer, start, &start_byte, 1, 1, 0) == ATT(INVALID_OFFSET));
	REQUIRE(start->write(&peer, start, &start_byte, 1, 0, BT_GATT_WRITE_FLAG_CMD) == ATT(WRITE_NOT_PERMITTED));
	quiet_tx(K_MSEC(30));
	REQUIRE(write_attr(start, &start_byte, 1) == 1);
	REQUIRE(write_attr(start, &start_byte, 1) == ATT(AUTHORIZATION));
	REQUIRE(write_attr(rx, buf, 0) == ATT(INVALID_ATTRIBUTE_LEN));
	REQUIRE(write_attr(rx, buf, sizeof(buf)) == ATT(INVALID_ATTRIBUTE_LEN));
	REQUIRE(rx->write(&peer, rx, buf, 1, 1, 0) == ATT(INVALID_OFFSET));
	REQUIRE(rx->write(&peer, rx, buf, 1, 0, BT_GATT_WRITE_FLAG_CMD) == ATT(WRITE_NOT_PERMITTED));
	REQUIRE(rx->write(&peer, rx, buf, 1, 0, BT_GATT_WRITE_FLAG_PREPARE) == ATT(WRITE_NOT_PERMITTED));
	receive_through(PROMPT);
	REQUIRE(strcmp(stream, FIRST_PROMPT) == 0);
	printk("\nBLE CASE PASS: advertising; USB arm; SC/passkey/L4; CCC then START; ATT validation\n");
}

static void test_editor(void)
{
	static const char input[] = "board ping LINK-1234"; /* Exactly one full RX write. */
	static const char expected[] = FIRST_PROMPT "board ping LINK-1234\r\nPONG LINK-1234\r\n" PROMPT;
	struct bt_gatt_indicate_params *p;
	uint8_t saved[20];

	BUILD_ASSERT(sizeof(input) - 1 == 20);
	send_rx(input);
	send_rx("\r");
	p = receive_tx();
	REQUIRE(p->len == sizeof(saved));
	memcpy(saved, p->data, sizeof(saved));
	quiet_tx(K_MSEC(30));
	p->func(&peer, p, 0);
	quiet_tx(K_MSEC(30));
	REQUIRE(p->len == sizeof(saved) && memcmp(saved, p->data, sizeof(saved)) == 0);
	release_tx(p);
	receive_through(PROMPT);
	REQUIRE(strcmp(stream, expected) == 0 && frames >= 3 && full_frames >= 1);

	send_rx("board ping DRFT\x1b[");
	send_rx("D\x1b[D");
	receive_through("\x1b[1D\x1b[1D");
	quiet_tx(K_MSEC(30));
	send_rx("A\n");
	receive_through(PROMPT);
	REQUIRE(strstr(stream, "\r\nPONG DRAFT\r\n"));
	send_rx("\x1b[A\n");
	receive_through("\r\nPONG DRAFT\r\n" PROMPT);
	send_rx("board ver\t\n");
	/* Do not mistake the previous prompt for the response to a new command. */
	confirm_tx(receive_tx());
	receive_through(PROMPT);
	REQUIRE(strstr(stream, "\r\nBOARD " CONFIG_BOARD_TARGET " Zephyr "));
	send_rx("board ble\n");
	receive_through("BLE pairing requires native USB\r\n" PROMPT);
	REQUIRE(!strstr(stream, TEST_PASSKEY_TEXT));
	printk("BLE CASE PASS: exact echo/CRLF/prompt, 20-byte framing, confirmation/destroy, idle editor, history, tab\n");
}

static void test_reconnect(void)
{
	send_rx("board ping abandoned");
	confirm_tx(receive_tx());
	peer_disconnect();
	REQUIRE(write_attr(rx, "\n", 1) == ATT(AUTHORIZATION));
	wait_closed(2);

	arm_and_connect();
	pair();
	REQUIRE(write_attr(start, &start_byte, 1) == ATT(CCC_IMPROPER_CONF));
	start_editor();
	/* Try a fresh command before the worker has had a chance to start its editor. */
	send_rx("\x1b[A\nboard ping fresh");
	send_rx("\n");
	receive_through("\r\nPONG fresh\r\n" PROMPT);
	REQUIRE(!strstr(stream, "abandoned") && !strstr(stream, "DRAFT") && !strstr(stream, "LINK-1234"));
	REQUIRE(!strstr(stream, TEST_PASSKEY_TEXT));
	REQUIRE(write_attr(ccc, disable, sizeof(disable)) == sizeof(disable));
	REQUIRE(write_attr(rx, "x", 1) == ATT(AUTHORIZATION));
	wait_closed(4);
	REQUIRE(atomic_get(&local_disconnects) == 1);
	printk("BLE CASE PASS: disconnect/reconnect clears editor and CCC; early RX; CCC disable closes\n");
}

static void test_timeout(void)
{
	struct bt_gatt_indicate_params *p;
	int64_t started, deadline;

	arm_and_connect();
	pair();
	started = k_uptime_get();
	start_editor();
	p = receive_tx();
	REQUIRE(strcmp(stream, FIRST_PROMPT) == 0);
	deadline = started + 3000;
	while ((atomic_get(&local_disconnects) == 1 || atomic_get(&unpairs) == 5) &&
	       k_uptime_get() < deadline) {
		k_sleep(K_MSEC(5));
	}
	REQUIRE(atomic_get(&local_disconnects) == 2 && k_uptime_get() - started >= 1800);
	/* Erase the volatile bond on disconnect, independently of ATT teardown. */
	REQUIRE(!atomic_get(&linked) && atomic_get(&refs) == 1 && atomic_get(&unpairs) == 6);
	REQUIRE(shell_execute_cmd(usb, "board ble") == -EBUSY);
	REQUIRE(write_attr(rx, "x", 1) == ATT(AUTHORIZATION));
	quiet_tx(K_NO_WAIT);
	p->func(&peer, p, BT_ATT_ERR_UNLIKELY);
	release_tx(p); /* Only destroy allows cleanup of stack-owned parameters. */
	wait_closed(6);

	arm_and_connect();
	pair();
	start_editor();
	receive_through(PROMPT);
	REQUIRE(strcmp(stream, FIRST_PROMPT) == 0);
	conn_cb->security_changed(&peer, BT_SECURITY_L3, BT_SECURITY_ERR_AUTH_FAIL);
	wait_closed(8);
	REQUIRE(atomic_get(&local_disconnects) == 3 && starts == 4);
	printk("BLE CASE PASS: unconfirmed TX times out; late destroy permits rearm; security failure closes\n");
}

int main(void)
{
	const struct shell *dummy = shell_backend_dummy_get_ptr();

	usb = shell_backend_uart_get_ptr();
	for (int64_t deadline = k_uptime_get() + 1000;
	     (!shell_ready(usb) || !shell_ready(dummy)) && k_uptime_get() < deadline;) {
		k_sleep(K_MSEC(1));
	}
	REQUIRE(shell_ready(usb) && shell_ready(dummy));
	discover_service();
	printk("\nBLE CASE PASS: service wire contract and LESC attributes\n");
	test_gate();
	test_editor();
	test_reconnect();
	test_timeout();
	REQUIRE(shell_ready(usb) && shell_execute_cmd(usb, "board ping USB-OK") == 0);
	printk("\nBLE TERMINAL FIXTURE PASS\n");
	return 0;
}
