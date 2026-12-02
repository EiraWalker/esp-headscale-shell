/* SPDX-License-Identifier: Apache-2.0 */
#include <errno.h>
#include <string.h>
#include <esp_wifi.h>
#include <zephyr/kernel.h>
#include <zephyr/net/net_if.h>
#include <zephyr/net/dhcpv4.h>
#include <zephyr/net/socket.h>
#include <zephyr/net/tls_credentials.h>
#include <zephyr/net/wifi_mgmt.h>
#include <zephyr/shell/shell.h>
#include <zephyr/shell/shell_dummy.h>
#include <zephyr/shell/shell_uart.h>
#include <zephyr/sys/atomic.h>
#include <zephyr/sys/util.h>
#include <zephyr/version.h>

#include "board_ble_shell.h"
#include "board_http.h"
#include "board_lan_commands.h"

#define PORT 2323
#define HTTP_PORT 8443
#define PSK_TAG 1
#define PSK_LEN 32
#define MAX_FRAME (2 + 32 + 63 + PSK_LEN)
#define TLS_PSK_AES128_GCM_SHA256 0x00A8
#define LAN_RX_SIZE 128
#define LEGACY_LINE_TIMEOUT_SEC 35
#define TERMINAL_TX_SIZE 512
#define TERMINAL_TX_TIMEOUT_SEC 2
#define TERMINAL_POLL_MS 10

BUILD_ASSERT(IS_ENABLED(CONFIG_SHELL_AUTOSTART));

static uint8_t ssid[32];
static uint8_t password[63];
static uint8_t psk[PSK_LEN];
static const char psk_identity[] = "zephyr-shell";
static size_t ssid_len, password_len;
static char serial_frame[2 * MAX_FRAME + 1];
static size_t serial_len;
static bool frame_overflow;
static atomic_t provisioned;
static K_SEM_DEFINE(provision_ready, 0, 1);
static K_MUTEX_DEFINE(value_lock);
static atomic_t net_error;
static struct net_if *wifi_iface;
static char value[96] = "0";

static void wipe(void *p, size_t len)
{
	volatile uint8_t *b = p;

	while (len--) {
		*b++ = 0;
	}
}

static void get_ip(char ip[NET_IPV4_ADDR_LEN])
{
	const struct net_in_addr *a = wifi_iface ?
		net_if_ipv4_get_global_addr(wifi_iface, NET_ADDR_PREFERRED) : NULL;

	if (!a || !net_addr_ntop(NET_AF_INET, a, ip, NET_IPV4_ADDR_LEN)) {
		strcpy(ip, "0.0.0.0");
	}
}

static int cmd_status(const struct shell *sh, size_t argc, char **argv)
{
	char ip[NET_IPV4_ADDR_LEN];

	get_ip(ip);
	shell_print(sh, "BOARD Zephyr %s uptime_ms=%lld ip=%s net_error=%ld", KERNEL_VERSION_STRING,
		    (long long)k_uptime_get(), ip, (long)atomic_get(&net_error));
	return 0;
}

static int cmd_version(const struct shell *sh, size_t argc, char **argv)
{
	shell_print(sh, "BOARD %s Zephyr %s", CONFIG_BOARD_TARGET, KERNEL_VERSION_STRING);
	return 0;
}

static int cmd_uptime(const struct shell *sh, size_t argc, char **argv)
{
	shell_print(sh, "UPTIME uptime_ms=%lld", (long long)k_uptime_get());
	return 0;
}

static int cmd_board_echo(const struct shell *sh, size_t argc, char **argv)
{
	/* Zephyr's quoted escapes can produce control bytes from printable input. */
	for (const unsigned char *p = (const unsigned char *)argv[1]; *p; p++) {
		if (*p < 32 || *p == 127) {
			shell_error(sh, "Echo requires text without control characters");
			return -EINVAL;
		}
	}
	shell_print(sh, "ECHO %s", argv[1]);
	return 0;
}

static int cmd_net(const struct shell *sh, size_t argc, char **argv)
{
	char ip[NET_IPV4_ADDR_LEN];
	long error = (long)atomic_get(&net_error);
	const char *state;

	get_ip(ip);
	if (error) {
		state = "error";
	} else if (strcmp(ip, "0.0.0.0") != 0) {
		state = "has_ipv4";
	} else if (atomic_get(&provisioned)) {
		state = "awaiting_ipv4";
	} else {
		state = "awaiting_usb_provision";
	}
	shell_print(sh, "NET state=%s ipv4=%s net_error=%ld", state, ip, error);
	return 0;
}

static int cmd_ping(const struct shell *sh, size_t argc, char **argv)
{
	shell_print(sh, "PONG %s", argv[1]);
	return 0;
}

static int cmd_set(const struct shell *sh, size_t argc, char **argv)
{
	if (strlen(argv[1]) >= sizeof(value)) {
		shell_error(sh, "Value must be at most %u bytes", (unsigned int)sizeof(value) - 1);
		return -EMSGSIZE;
	}
	k_mutex_lock(&value_lock, K_FOREVER);
	strcpy(value, argv[1]);
	k_mutex_unlock(&value_lock);
	shell_print(sh, "VALUE %s", argv[1]);
	return 0;
}

static int cmd_get(const struct shell *sh, size_t argc, char **argv)
{
	char snapshot[sizeof(value)];

	k_mutex_lock(&value_lock, K_FOREVER);
	strcpy(snapshot, value);
	k_mutex_unlock(&value_lock);
	shell_print(sh, "VALUE %s", snapshot);
	return 0;
}

static void finish_provision(const struct shell *sh)
{
	uint8_t frame[MAX_FRAME];
	size_t count = frame_overflow ? 0 : hex2bin(serial_frame, serial_len, frame, sizeof(frame));
	bool ok = count >= 2 && frame[0] >= 1 && frame[0] <= sizeof(ssid) &&
		  frame[1] >= 8 && frame[1] <= sizeof(password) &&
		  count == 2U + frame[0] + frame[1] + PSK_LEN;

	if (ok) {
		ssid_len = frame[0];
		password_len = frame[1];
		memcpy(ssid, frame + 2, ssid_len);
		memcpy(password, frame + 2 + ssid_len, password_len);
		memcpy(psk, frame + 2 + ssid_len + password_len, sizeof(psk));
	}
	wipe(frame, sizeof(frame));
	wipe(serial_frame, sizeof(serial_frame));
	shell_set_bypass(sh, NULL, NULL);
	if (ok) {
		atomic_set(&provisioned, 1);
		shell_print(sh, "PROVISION accepted; credentials volatile");
		k_sem_give(&provision_ready);
	} else {
		shell_error(sh, "PROVISION rejected");
	}
}

static void provision_input(const struct shell *sh, uint8_t *data, size_t len, void *user_data)
{
	for (size_t i = 0; i < len; i++) {
		if (data[i] == '\r' || data[i] == '\n' || data[i] == 3) {
			frame_overflow |= data[i] == 3;
			finish_provision(sh);
			return;
		}
		if (serial_len == sizeof(serial_frame) - 1) {
			frame_overflow = true;
		} else {
			serial_frame[serial_len++] = data[i];
		}
	}
}

static int cmd_provision(const struct shell *sh, size_t argc, char **argv)
{
	if (sh != shell_backend_uart_get_ptr() || atomic_get(&provisioned)) {
		shell_error(sh, "Provisioning requires USB and an unprovisioned boot");
		return -EPERM;
	}
	serial_len = 0;
	frame_overflow = false;
	shell_set_bypass(sh, provision_input, NULL);
	shell_print(sh, "PROVISION READY");
	return 0;
}

#define BOARD_SUBCOMMAND(name, help, handler, argc) SHELL_CMD_ARG(name, NULL, help, handler, argc, 0),
SHELL_STATIC_SUBCMD_SET_CREATE(board_cmds,
	BOARD_LAN_COMMANDS(BOARD_SUBCOMMAND)
	SHELL_CMD_ARG(provision, NULL, "Start secure no-echo provisioning (USB only)", cmd_provision, 1, 0),
#if defined(CONFIG_BT)
	SHELL_CMD_ARG(ble, NULL, "Arm BLE shell pairing (USB only)", board_ble_arm, 1, 0),
#endif
	SHELL_SUBCMD_SET_END
);
#undef BOARD_SUBCOMMAND
SHELL_CMD_REGISTER(board, &board_cmds, "ESP32-S3 board commands", NULL);

static int send_all(int fd, const void *data, size_t len)
{
	const uint8_t *buf = data;

	while (len) {
		ssize_t n = zsock_send(fd, buf, len, 0);

		if (n <= 0) {
			return -EIO;
		}
		buf += n;
		len -= n;
	}
	return 0;
}

/* Only the shell thread uses the socket once the legacy server sends the ACK.
 * These buffers coalesce per-keystroke shell writes without changing bytes.
 */
struct terminal_transport {
	int fd;
	shell_transport_handler_t notify;
	const struct shell *shell;
	uint8_t rx[LAN_RX_SIZE];
	uint8_t tx[TERMINAL_TX_SIZE];
	size_t rx_pos, rx_len, tx_len;
	bool ended;
};

static struct terminal_transport terminal;
static K_SEM_DEFINE(terminal_ended, 0, 1);

static int terminal_init(const struct shell_transport *transport, const void *config,
			 shell_transport_handler_t handler, void *context)
{
	struct terminal_transport *t = transport->ctx;

	ARG_UNUSED(config);
	t->notify = handler;
	t->shell = context;
	return 0;
}

static int terminal_uninit(const struct shell_transport *transport)
{
	ARG_UNUSED(transport);
	return 0;
}

static int terminal_enable(const struct shell_transport *transport, bool blocking_tx)
{
	ARG_UNUSED(transport);
	ARG_UNUSED(blocking_tx);
	return 0;
}

static void terminal_end(struct terminal_transport *t)
{
	t->ended = true;
	k_sem_give(&terminal_ended);
}

static void terminal_flush(struct terminal_transport *t)
{
	if (t->tx_len && !t->ended && send_all(t->fd, t->tx, t->tx_len)) {
		terminal_end(t);
	}
	t->tx_len = 0;
}

static int terminal_write(const struct shell_transport *transport, const void *data,
			  size_t length, size_t *count)
{
	struct terminal_transport *t = transport->ctx;
	const uint8_t *bytes = data;

	/* Zephyr asserts successful transport writes. On failure the session ends
	 * and any further output is discarded until the shell thread is joined.
	 */
	*count = length;
	while (length && !t->ended) {
		size_t n = MIN(length, sizeof(t->tx) - t->tx_len);

		memcpy(t->tx + t->tx_len, bytes, n);
		t->tx_len += n;
		bytes += n;
		length -= n;
		if (t->tx_len == sizeof(t->tx)) {
			terminal_flush(t);
		}
	}
	return 0;
}

static int terminal_read(const struct shell_transport *transport, void *data,
			 size_t length, size_t *count)
{
	struct terminal_transport *t = transport->ctx;

	*count = 0;
	/* shell_start flushes RX before becoming active; keep the upgrade suffix. */
	if (t->ended || !shell_ready(t->shell)) {
		return 0;
	}
	if (t->rx_pos == t->rx_len) {
		/* Send results before reading EOF/close_notify. Pinned sockets_tls
		 * refuses sends after processing close_notify on TLS 1.2 streams.
		 * This also delivers the VT100 query before resize waits for a reply.
		 */
		terminal_flush(t);
		if (t->ended) {
			return 0;
		}
		ssize_t n = zsock_recv(t->fd, t->rx, sizeof(t->rx), ZSOCK_MSG_DONTWAIT);

		if (n <= 0) {
			/* No data is normal while a user pauses editing. */
			if (n == 0 || errno != EAGAIN) {
				terminal_end(t);
			}
			return 0;
		}
		t->rx_pos = 0;
		t->rx_len = n;
	}
	*count = MIN(length, t->rx_len - t->rx_pos);
	memcpy(data, t->rx + t->rx_pos, *count);
	t->rx_pos += *count;
	return 0;
}

static void terminal_update(const struct shell_transport *transport)
{
	terminal_flush(transport->ctx);
}

static const struct shell_transport_api terminal_api = {
	.init = terminal_init,
	.uninit = terminal_uninit,
	.enable = terminal_enable,
	.write = terminal_write,
	.read = terminal_read,
	.update = terminal_update,
};

static const struct shell_transport terminal_iface = { .api = &terminal_api, .ctx = &terminal };
SHELL_DEFINE(shell_tls, CONFIG_SHELL_PROMPT_UART, &terminal_iface, 0, 0, SHELL_FLAG_OLF_CRLF);

static void serve_terminal(int fd, const uint8_t *prefetch, size_t len)
{
	static const struct shell_backend_config_flags flags = SHELL_DEFAULT_BACKEND_CONFIG_FLAGS;
	const struct zsock_timeval timeout = { .tv_sec = TERMINAL_TX_TIMEOUT_SEC };
	static const char ack[] = BOARD_LAN_TERMINAL_ACK;

	if (zsock_setsockopt(fd, ZSOCK_SOL_SOCKET, ZSOCK_SO_SNDTIMEO,
			    &timeout, sizeof(timeout)) < 0 ||
	    send_all(fd, ack, sizeof(ack) - 1)) {
		return;
	}
	k_sem_reset(&terminal_ended);
	terminal.fd = fd;
	memcpy(terminal.rx, prefetch, len);
	terminal.rx_len = len;
	if (!shell_init(&shell_tls, NULL, flags, false, 0)) {
		/* Kick the editor periodically without racing its TLS socket I/O. */
		do {
			terminal.notify(SHELL_TRANSPORT_EVT_RX_RDY, (void *)terminal.shell);
		} while (k_sem_take(&terminal_ended, K_MSEC(TERMINAL_POLL_MS)) != 0);
		/* Uninit purges history. Join before the server can close/reuse fd. */
		shell_uninit(&shell_tls, NULL);
		k_thread_join(shell_tls.thread, K_FOREVER);
	}
	wipe(&terminal, sizeof(terminal));
}

static int send_prompt(int fd)
{
	return send_all(fd, "zephyr> ", 8);
}

static int serve_line(int fd, const struct board_lan_line *line, enum board_lan_line_result result)
{
	const struct shell *sh = shell_backend_dummy_get_ptr();
	static const char invalid[] = "Invalid or oversized command\r\n";
	static const char unavailable[] = "Command not available over TLS; type help\r\n";
	const char *command;
	const char *out;
	size_t count;

	if (result == BOARD_LAN_EMPTY) {
		return 0;
	}
	if (result == BOARD_LAN_INVALID) {
		return send_all(fd, invalid, sizeof(invalid) - 1);
	}
	command = board_lan_command(line->text);
	if (!command) {
		return send_all(fd, unavailable, sizeof(unavailable) - 1);
	}
	shell_backend_dummy_clear_output(sh);
	(void)shell_execute_cmd(sh, command);
	out = shell_backend_dummy_get_output(sh, &count);
	return send_all(fd, out, count);
}

static void serve_client(int fd)
{
	uint8_t input[LAN_RX_SIZE];
	struct board_lan_line line = {0};
	const struct zsock_timeval timeout = { .tv_sec = LEGACY_LINE_TIMEOUT_SEC };

	if (zsock_setsockopt(fd, ZSOCK_SOL_SOCKET, ZSOCK_SO_RCVTIMEO, &timeout, sizeof(timeout)) < 0 ||
	    zsock_setsockopt(fd, ZSOCK_SOL_SOCKET, ZSOCK_SO_SNDTIMEO, &timeout, sizeof(timeout)) < 0 ||
	    send_prompt(fd)) {
		return;
	}

	for (;;) {
		ssize_t n = zsock_recv(fd, input, sizeof(input), 0);

		if (n <= 0) {
			return;
		}
		for (ssize_t i = 0; i < n; i++) {
			enum board_lan_line_result result = board_lan_parse_byte(&line, input[i]);

			if (result == BOARD_LAN_MORE) {
				continue;
			}
			if (result == BOARD_LAN_TERMINAL) {
				serve_terminal(fd, input + i + 1, n - i - 1);
				return;
			}
			if (serve_line(fd, &line, result) || send_prompt(fd)) {
				return;
			}
		}
	}
}

static int open_tls_listener(const char *ip, uint16_t port, int backlog)
{
	const sec_tag_t tag = PSK_TAG;
	const int suite = TLS_PSK_AES128_GCM_SHA256;
	struct net_sockaddr_in addr = { .sin_family = NET_AF_INET, .sin_port = net_htons(port) };
	int err = net_addr_pton(NET_AF_INET, ip, &addr.sin_addr);

	if (err < 0) {
		return err;
	}
	int fd = zsock_socket(NET_AF_INET, NET_SOCK_STREAM, NET_IPPROTO_TLS_1_2);

	if (fd < 0) {
		return -errno;
	}
	if (zsock_setsockopt(fd, ZSOCK_SOL_TLS, ZSOCK_TLS_SEC_TAG_LIST, &tag, sizeof(tag)) < 0 ||
	    zsock_setsockopt(fd, ZSOCK_SOL_TLS, ZSOCK_TLS_CIPHERSUITE_LIST, &suite, sizeof(suite)) < 0 ||
	    zsock_bind(fd, (struct net_sockaddr *)&addr, sizeof(addr)) < 0 ||
	    zsock_listen(fd, backlog) < 0) {
		err = -errno;

		zsock_close(fd);
		return err;
	}
	return fd;
}

static int serve_lan(const char *ip)
{
	int fd = open_tls_listener(ip, PORT, 2);

	if (fd < 0) {
		return fd;
	}
	int http = open_tls_listener(ip, HTTP_PORT, 1);

	if (http >= 0) {
		board_http_start(http);
		printk("BOARD HTTP TLS ready %s:%d\n", ip, HTTP_PORT);
	} else {
		printk("BOARD HTTP TLS unavailable: %d\n", http);
	}
	printk("BOARD TLS ready %s:%d\n", ip, PORT);
	for (;;) {
		int client = zsock_accept(fd, NULL, NULL);

		if (client >= 0) {
			serve_client(client);
			zsock_close(client);
		} else {
			k_sleep(K_MSEC(100));
		}
	}
}

int main(void)
{
	struct wifi_connect_req_params wifi = {
		.band = WIFI_FREQ_BAND_2_4_GHZ,
		.channel = WIFI_CHANNEL_ANY,
		.security = WIFI_SECURITY_TYPE_PSK,
		.mfp = WIFI_MFP_OPTIONAL,
	};
	char ip[NET_IPV4_ADDR_LEN];
	int err;

	wifi_iface = net_if_get_wifi_sta();
	if (!wifi_iface) {
		atomic_set(&net_error, -ENODEV);
		return 0;
	}
	if (esp_wifi_set_storage(WIFI_STORAGE_RAM) != ESP_OK) {
		atomic_set(&net_error, -EIO);
		return 0;
	}
	printk("BOARD USB ready; LAN requires provisioning\n");
	k_sem_take(&provision_ready, K_FOREVER);
	wifi.ssid = ssid;
	wifi.ssid_length = ssid_len;
	wifi.psk = password;
	wifi.psk_length = password_len;
	err = tls_credential_add(PSK_TAG, TLS_CREDENTIAL_PSK, psk, sizeof(psk));
	if (!err) {
		err = tls_credential_add(PSK_TAG, TLS_CREDENTIAL_PSK_ID, psk_identity,
					 sizeof(psk_identity) - 1);
	}
	if (!err) {
		err = net_mgmt(NET_REQUEST_WIFI_CONNECT, wifi_iface, &wifi, sizeof(wifi));
	}
	wipe(password, sizeof(password));
	wipe(ssid, sizeof(ssid));
	if (err) {
		atomic_set(&net_error, err);
		return 0;
	}
	net_dhcpv4_start(wifi_iface);
	for (int attempt = 0; attempt < 100; attempt++) {
		get_ip(ip);
		if (strcmp(ip, "0.0.0.0") != 0) {
			err = serve_lan(ip);
			atomic_set(&net_error, err);
			return 0;
		}
		k_sleep(K_MSEC(500));
	}
	atomic_set(&net_error, -ETIMEDOUT);
	return 0;
}
