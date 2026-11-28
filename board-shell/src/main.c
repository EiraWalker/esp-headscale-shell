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

#include "board_lan_commands.h"

#define PORT 2323
#define PSK_TAG 1
#define PSK_LEN 32
#define MAX_FRAME (2 + 32 + 63 + PSK_LEN)
#define MAX_COMMAND 192
#define TLS_PSK_AES128_GCM_SHA256 0x00A8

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
	shell_print(sh, "VALUE %s", value);
	k_mutex_unlock(&value_lock);
	return 0;
}

static int cmd_get(const struct shell *sh, size_t argc, char **argv)
{
	k_mutex_lock(&value_lock, K_FOREVER);
	shell_print(sh, "VALUE %s", value);
	k_mutex_unlock(&value_lock);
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
	SHELL_SUBCMD_SET_END
);
#undef BOARD_SUBCOMMAND
SHELL_CMD_REGISTER(board, &board_cmds, "ESP32-S3 board commands", NULL);

static int send_all(int fd, const char *buf, size_t len)
{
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

static int send_prompt(int fd)
{
	return send_all(fd, "zephyr> ", 8);
}

static void serve_client(int fd)
{
	const struct shell *sh = shell_backend_dummy_get_ptr();
	char input[128], line[MAX_COMMAND];
	size_t used = 0;
	bool invalid = false;
	struct zsock_timeval timeout = { .tv_sec = 35 };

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
			uint8_t c = (uint8_t)input[i];

			if (c == '\r') {
				continue;
			}
			if (c != '\n') {
				if (c < 32 || c == 127 || used == sizeof(line) - 1) {
					invalid = true;
				} else {
					line[used++] = c;
				}
				continue;
			}
			if (invalid) {
				static const char msg[] = "Invalid or oversized command\r\n";

				if (send_all(fd, msg, sizeof(msg) - 1)) {
					return;
				}
			} else if (used) {
				const char *command;

				line[used] = 0;
				command = board_lan_command(line);
				if (command) {
					size_t count;
					const char *out;

					shell_backend_dummy_clear_output(sh);
					(void)shell_execute_cmd(sh, command);
					out = shell_backend_dummy_get_output(sh, &count);
					if (send_all(fd, out, count)) {
						return;
					}
				} else {
					static const char msg[] = "Command not available over TLS; type help\r\n";

					if (send_all(fd, msg, sizeof(msg) - 1)) {
						return;
					}
				}
			}
			used = 0;
			invalid = false;
			if (send_prompt(fd)) {
				return;
			}
		}
	}
}

static int serve_lan(const char *ip)
{
	const sec_tag_t tag = PSK_TAG;
	const int suite = TLS_PSK_AES128_GCM_SHA256;
	struct net_sockaddr_in addr = { .sin_family = NET_AF_INET, .sin_port = net_htons(PORT) };
	int fd = zsock_socket(NET_AF_INET, NET_SOCK_STREAM, NET_IPPROTO_TLS_1_2);

	if (fd < 0) {
		return -errno;
	}
	if (net_addr_pton(NET_AF_INET, ip, &addr.sin_addr) ||
	    zsock_setsockopt(fd, ZSOCK_SOL_TLS, ZSOCK_TLS_SEC_TAG_LIST, &tag, sizeof(tag)) < 0 ||
	    zsock_setsockopt(fd, ZSOCK_SOL_TLS, ZSOCK_TLS_CIPHERSUITE_LIST, &suite, sizeof(suite)) < 0 ||
	    zsock_bind(fd, (struct net_sockaddr *)&addr, sizeof(addr)) < 0 || zsock_listen(fd, 2) < 0) {
		int err = -errno;

		zsock_close(fd);
		return err;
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
