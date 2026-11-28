/* SPDX-License-Identifier: Apache-2.0 */
#include <zephyr/net/socket.h>

static ssize_t fixture_send(int fd, const void *data, size_t len, int flags);
static ssize_t fixture_recv(int fd, void *data, size_t len, int flags);
static int fixture_setsockopt(int fd, int level, int opt, const void *val, net_socklen_t size);
static int64_t fixture_clock(void);

/* Run the production session and its actual Zephyr editor on the emulator;
 * substitute socket I/O and advance its idle clock without real-time waiting.
 */
#define main esp_board_entry
#define zsock_send fixture_send
#define zsock_recv fixture_recv
#define zsock_setsockopt fixture_setsockopt
#define k_uptime_get fixture_clock
#include "../src/main.c"
#undef k_uptime_get
#undef zsock_setsockopt
#undef zsock_recv
#undef zsock_send
#undef main

struct segment {
	const char *data;
	size_t len;
};
#define SEG(s) { s, sizeof(s) - 1 }

enum fixture_end { PEER_EOF, LEGACY_TIMEOUT, RX_ERROR, TX_TIMEOUT };

static const struct segment *segments;
static char output[8192];
static size_t out_len, next_segment;
static bool disconnected, upgraded;
static unsigned int idle_reads, timeout_options;
static int64_t clock_offset;
static enum fixture_end end_mode;
static const int fixture_fd = 123; /* Same FD reused for every run. */
static k_tid_t server;

static int64_t fixture_clock(void)
{
	return k_uptime_get() + clock_offset;
}

static ssize_t fixture_send(int fd, const void *data, size_t len, int flags)
{
	__ASSERT_NO_MSG(fd == fixture_fd && !disconnected && flags == 0);
	__ASSERT_NO_MSG(upgraded == (k_current_get() != server));
	if (upgraded && end_mode == TX_TIMEOUT) {
		disconnected = true;
		errno = EAGAIN;
		return -1;
	}
	/* Force short positive writes so exact byte-stream assertions cover them. */
	len = MIN(len, 29U);
	__ASSERT_NO_MSG(out_len + len < sizeof(output));
	memcpy(output + out_len, data, len);
	out_len += len;
	output[out_len] = '\0';
	if (strstr(output, "ZEPHYR TERMINAL 1\r\n")) {
		upgraded = true;
	}
	return len;
}

static ssize_t fixture_recv(int fd, void *data, size_t len, int flags)
{
	const struct segment *s = &segments[next_segment];

	__ASSERT_NO_MSG(fd == fixture_fd && !disconnected);
	__ASSERT_NO_MSG(upgraded == (k_current_get() != server));
	__ASSERT_NO_MSG(flags == (upgraded ? ZSOCK_MSG_DONTWAIT : 0));
	__ASSERT_NO_MSG(out_len >= 8 && memcmp(output, "zephyr> ", 8) == 0);
	if (!s->data) {
		if (s->len && idle_reads < s->len) {
			__ASSERT_NO_MSG(upgraded);
			idle_reads++;
			clock_offset += MSEC_PER_SEC;
			errno = EAGAIN;
			return -1;
		}
		if (s->len) {
			s = &segments[++next_segment];
		}
	}
	if (!s->data) {
		disconnected = true;
		if (end_mode == LEGACY_TIMEOUT) {
			__ASSERT_NO_MSG(!upgraded);
			errno = EAGAIN;
			return -1;
		}
		if (end_mode == RX_ERROR) {
			errno = EIO;
			return -1;
		}
		return 0;
	}
	next_segment++;
	__ASSERT_NO_MSG(s->len <= len);
	memcpy(data, s->data, s->len);
	return s->len;
}

static int fixture_setsockopt(int fd, int level, int opt, const void *val, net_socklen_t size)
{
	const struct zsock_timeval *timeout = val;

	__ASSERT_NO_MSG(fd == fixture_fd && level == ZSOCK_SOL_SOCKET && size == sizeof(*timeout));
	__ASSERT_NO_MSG(timeout_options < 3 && timeout->tv_usec == 0);
	__ASSERT_NO_MSG(opt == (timeout_options == 0 ? ZSOCK_SO_RCVTIMEO : ZSOCK_SO_SNDTIMEO));
	__ASSERT_NO_MSG(timeout->tv_sec == (timeout_options == 2 ? 2 : 35));
	timeout_options++;
	return 0;
}

static void run_session(const struct segment *input, enum fixture_end end)
{
	segments = input;
	out_len = next_segment = 0;
	output[0] = '\0';
	disconnected = upgraded = false;
	clock_offset = idle_reads = timeout_options = 0;
	end_mode = end;
	serve_client(fixture_fd);
	__ASSERT(disconnected, "Session ended before the fixture's scripted disconnect");
	__ASSERT_NO_MSG(timeout_options == (upgraded ? 3 : 2));
	__ASSERT_NO_MSG(!shell_tls.ctx->tid);
}

int main(void)
{
	static const struct segment legacy[] = {
		SEG(":terminal-v1\r\nboard ping LEGACY\r\nboard\nhistory\nboard provision\n"),
		{0},
	};
	static const struct segment interactive[] = {
		SEG(":term"),
		SEG("inal-v1\nboard ping markedX\bY\x7f\n\x1b[A\nboard ver" "\x09" "\n"),
		SEG("clear\nboard echo \"zephyr> \"\nboard provision\n:terminal-v1\n"),
		SEG("board 	\x15" "board ping LAST\nboard ping unfinished"),
		{0},
	};
	static const struct segment reconnect[] = { SEG(":terminal-v1\n\x1b[A\nhistory\n"), {0} };
	static const struct segment no_input[] = { SEG(":terminal-v1\n"), {0} };
	static const struct segment idle_edit[] = {
		SEG(":terminal-v1\nboard ping IDLE-HISTORY\nboard ping IDLE-DRFT\x1b[D\x1b[D"),
		{ .len = 40 }, /* 40 seconds on the fixture clock, across repeated no-data polls. */
		SEG("A\n\x1b[A\x1b[A\nboard ping idle-unfinished"),
		{0},
	};
	static const char native_start[] = "zephyr> ZEPHYR TERMINAL 1\r\n\r\nzephyr> ";
	static const char marked[] = "\r\nPONG marked\r\n";
	static const char unavailable[] = "Command not available over TLS; type help\r\n";
	const char *p;

	server = k_current_get();
	while (!shell_ready(shell_backend_dummy_get_ptr()) ||
	       !shell_ready(shell_backend_uart_get_ptr())) {
		k_sleep(K_MSEC(1));
	}
	run_session(legacy, LEGACY_TIMEOUT);
	__ASSERT_NO_MSG(!upgraded && strstr(output, "PONG LEGACY\r\n"));
	__ASSERT_NO_MSG(strstr(output, "ESP32-S3 board commands"));
	p = output;
	for (size_t i = 0; i < 3; i++) {
		p = strstr(p, unavailable);
		__ASSERT_NO_MSG(p);
		p += sizeof(unavailable) - 1;
	}

	run_session(interactive, PEER_EOF);
	__ASSERT_NO_MSG(upgraded && memcmp(output, native_start, sizeof(native_start) - 1) == 0);
	p = strstr(output, marked);
	__ASSERT_NO_MSG(p && strstr(p + sizeof(marked) - 1, marked));
	__ASSERT_NO_MSG(strstr(output, "\x1b[H\x1b[2J"));
	__ASSERT_NO_MSG(strstr(output, "\r\nBOARD "));
	__ASSERT_NO_MSG(strstr(output, "\r\nECHO zephyr> \r\n"));
	__ASSERT_NO_MSG(strstr(output, "Provisioning requires USB and an unprovisioned boot"));
	__ASSERT_NO_MSG(!strstr(output, "PROVISION READY") && !atomic_get(&provisioned));
	__ASSERT_NO_MSG(!strstr(output + sizeof(native_start) - 1, "ZEPHYR TERMINAL 1\r\n"));
	/* At the default width, status/ping share the first row; net starts the second. */
	__ASSERT_NO_MSG(strstr(output, "\r\n  status\x1b[5Cping"));
	__ASSERT_NO_MSG(strstr(output, "\r\n  net\x1b[8Cprovision"));
	__ASSERT_NO_MSG(strstr(output, "\r\nPONG LAST\r\n"));
	__ASSERT_NO_MSG(!strstr(output, "PONG unfinished"));
	__ASSERT_NO_MSG(shell_ready(shell_backend_uart_get_ptr()));

	run_session(reconnect, PEER_EOF);
	__ASSERT_NO_MSG(upgraded && memcmp(output, native_start, sizeof(native_start) - 1) == 0);
	__ASSERT_NO_MSG(!strstr(output, "marked") && !strstr(output, "unfinished"));
	run_session(no_input, PEER_EOF);
	__ASSERT_NO_MSG(strcmp(output, native_start) == 0);
	run_session(idle_edit, RX_ERROR);
	__ASSERT_NO_MSG(idle_reads == 40 && strstr(output, "\r\nPONG IDLE-DRAFT\r\n"));
	p = strstr(output, "\r\nPONG IDLE-HISTORY\r\n");
	__ASSERT_NO_MSG(p && strstr(p + 1, "\r\nPONG IDLE-HISTORY\r\n"));
	__ASSERT_NO_MSG(!strstr(output, "\r\nPONG idle-unfinished\r\n"));
	run_session(reconnect, PEER_EOF);
	__ASSERT_NO_MSG(!strstr(output, "IDLE-") && !strstr(output, "idle-unfinished"));
	run_session(no_input, TX_TIMEOUT);
	__ASSERT_NO_MSG(strcmp(output, "zephyr> ZEPHYR TERMINAL 1\r\n") == 0);
	run_session(no_input, PEER_EOF);
	__ASSERT_NO_MSG(strcmp(output, native_start) == 0);
	printk("TERMINAL FIXTURE PASS\n");
	return 0;
}
