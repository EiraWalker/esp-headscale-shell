/* SPDX-License-Identifier: Apache-2.0 */
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <zephyr/kernel.h>
#include <zephyr/net/http/parser.h>
#include <zephyr/net/socket.h>

#include "board_http.h"

#define HTTP_WORKER_STACK 6144
#define HTTP_HEADER_TIMEOUT_MS 3000
#define HTTP_WRITE_TIMEOUT_MS 1000
#define HTTP_ACCEPT_PAUSE_MS 200

BUILD_ASSERT(CONFIG_MBEDTLS_SSL_IN_CONTENT_LEN >= CONFIG_HTTP_PARSER_MAX_HEADER_SIZE);

struct http_request {
	const char *target;
	size_t target_len;
	bool transfer_encoding;
	bool reading_host;
	bool host_valid;
	unsigned int host_fields;
};

static K_THREAD_STACK_DEFINE(http_stack, HTTP_WORKER_STACK);
static struct k_thread http_thread;

static int set_deadline(int fd, int option, int64_t deadline)
{
	int64_t ms = deadline - k_uptime_get();

	if (ms <= 0) {
		return -ETIMEDOUT;
	}
	struct zsock_timeval timeout = {
		.tv_sec = ms / MSEC_PER_SEC,
		.tv_usec = (ms % MSEC_PER_SEC) * USEC_PER_MSEC,
	};

	return zsock_setsockopt(fd, ZSOCK_SOL_SOCKET, option, &timeout, sizeof(timeout));
}

/* Return the first header block only. 0 = too large, negative = closed/timed out. */
static ssize_t receive_headers(int fd, char *buf, size_t capacity)
{
	const int64_t deadline = k_uptime_get() + HTTP_HEADER_TIMEOUT_MS;
	size_t used = 0;

	while (used < capacity) {
		size_t start = used >= 3 ? used - 3 : 0;

		if (set_deadline(fd, ZSOCK_SO_RCVTIMEO, deadline) < 0) {
			return -1;
		}
		ssize_t n = zsock_recv(fd, buf + used, capacity - used, 0);

		if (n <= 0 || k_uptime_get() >= deadline) {
			return -1;
		}
		used += n;
		for (size_t i = start; i + 4 <= used; ++i) {
			if (memcmp(buf + i, "\r\n\r\n", 4) == 0) {
				return i + 4;
			}
		}
	}
	return 0;
}

static int capture_target(struct http_parser *parser, const char *at, size_t len)
{
	struct http_request *request = parser->data;

	/* The parser is run once on the complete header block, so at is contiguous. */
	request->target = at;
	request->target_len = len;
	return 0;
}

static int check_field(struct http_parser *parser, const char *at, size_t len)
{
	struct http_request *request = parser->data;
	static const char transfer_encoding[] = "Transfer-Encoding";

	request->reading_host = len == sizeof("Host") - 1 && strncasecmp(at, "Host", len) == 0;
	if (request->reading_host) {
		request->host_fields++;
	}
	if (len == sizeof(transfer_encoding) - 1 && strncasecmp(at, transfer_encoding, len) == 0) {
		request->transfer_encoding = true;
	}
	return 0;
}

static int check_value(struct http_parser *parser, const char *at, size_t len)
{
	struct http_request *request = parser->data;

	if (!request->reading_host) {
		return 0;
	}
	while (len && (at[len - 1] == ' ' || at[len - 1] == '	')) {
		--len;
	}
	/* Host is never input to routing or the response. */
	request->host_valid = len > 0;
	for (size_t i = 0; i < len; ++i) {
		unsigned char byte = at[i];

		if (byte <= ' ' || byte >= 127 || strchr("/\\?#@,", byte) != NULL) {
			request->host_valid = false;
			break;
		}
	}
	return 0;
}

static int stop_at_headers(struct http_parser *parser)
{
	http_parser_pause(parser, 1);
	return 0;
}

static void respond(int fd, const char *status, const char *type, const char *extra,
		    const char *body)
{
	char wire[512];
	int size = snprintf(wire, sizeof(wire),
			    "HTTP/1.1 %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\n"
			    "Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n"
			    "Connection: close\r\n%s\r\n%s", status, type, strlen(body), extra, body);
	const int64_t deadline = k_uptime_get() + HTTP_WRITE_TIMEOUT_MS;

	if (size < 0 || (size_t)size >= sizeof(wire)) {
		return;
	}
	for (size_t sent = 0; sent < (size_t)size;) {
		if (set_deadline(fd, ZSOCK_SO_SNDTIMEO, deadline) < 0) {
			return;
		}
		ssize_t n = zsock_send(fd, wire + sent, size - sent, 0);

		if (n <= 0) {
			return;
		}
		sent += n;
	}
}

static void serve_http(int fd)
{
	static const struct http_parser_settings settings = {
		.on_url = capture_target,
		.on_header_field = check_field,
		.on_header_value = check_value,
		.on_headers_complete = stop_at_headers,
	};
	static const char plain[] = "text/plain; charset=utf-8";
	char headers[CONFIG_HTTP_PARSER_MAX_HEADER_SIZE];
	struct http_request request = {0};
	struct http_parser parser = {0};
	ssize_t count = receive_headers(fd, headers, sizeof(headers));

	if (count < 0) {
		return;
	}
	if (count == 0) {
		respond(fd, "431 Request Header Fields Too Large", plain, "", "Headers too large\n");
		return;
	}

	http_parser_init(&parser, HTTP_REQUEST);
	parser.data = &request;
	size_t parsed = http_parser_execute(&parser, &settings, headers, count);

	/* The parser pauses on the last LF. No body, upgrades or transfer coding. */
	if (HTTP_PARSER_ERRNO(&parser) != HPE_PAUSED || parsed != (size_t)count - 1 ||
	    !request.target ||
	    parser.http_major != 1 || parser.http_minor > 1 || parser.upgrade ||
	    request.host_fields > 1 || (request.host_fields && !request.host_valid) ||
	    (parser.http_minor == 1 && request.host_fields == 0)) {
		respond(fd, "400 Bad Request", plain, "", "Bad request\n");
	} else if (parser.method != HTTP_GET) {
		/* HEAD is not served, and its error response cannot have a message body. */
		respond(fd, "405 Method Not Allowed", plain, "Allow: GET\r\n",
			parser.method == HTTP_HEAD ? "" : "GET only\n");
	} else if (request.transfer_encoding ||
		   ((parser.flags & F_CONTENTLENGTH) && parser.content_length != 0)) {
		respond(fd, "400 Bad Request", plain, "", "No request body allowed\n");
	} else if (request.target_len == 1 && request.target[0] == '/') {
		respond(fd, "200 OK", "text/html; charset=utf-8", "",
			"<!doctype html><meta charset=utf-8><title>Zephyr</title>"
			"<h1>Zephyr</h1><p>Board status: online.</p><p><a href=/healthz>Health</a></p>\n");
	} else if (request.target_len == sizeof("/healthz") - 1 &&
		   memcmp(request.target, "/healthz", request.target_len) == 0) {
		respond(fd, "200 OK", "application/json", "", "{\"status\":\"ok\"}\n");
	} else {
		respond(fd, "404 Not Found", plain, "", "Not found\n");
	}
}

static void http_worker(void *arg, void *unused1, void *unused2)
{
	const int listener = POINTER_TO_INT(arg);

	for (;;) {
		/* Zephyr completes the bounded TLS handshake before returning a client. */
		int client = zsock_accept(listener, NULL, NULL);

		if (client >= 0) {
			serve_http(client);
			zsock_close(client);
		}
		/* Bound HTTP churn while graceful closes occupy the shared TCP pool. */
		k_sleep(K_MSEC(HTTP_ACCEPT_PAUSE_MS));
	}
}

void board_http_start(int listener)
{
	k_thread_create(&http_thread, http_stack, K_THREAD_STACK_SIZEOF(http_stack), http_worker,
			INT_TO_POINTER(listener), NULL, NULL, K_PRIO_PREEMPT(5), 0, K_NO_WAIT);
}
