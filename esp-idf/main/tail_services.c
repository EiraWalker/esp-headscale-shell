/* SPDX-License-Identifier: Apache-2.0 */
#include "tail_services.h"
#include "board_console.h"

#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#define HTTP_HEADER_CAPACITY 1536

struct http_input {
    size_t used;
    char headers[HTTP_HEADER_CAPACITY];
};

enum http_result {
    HTTP_INCOMPLETE, HTTP_HOME, HTTP_HEALTH, HTTP_NOT_FOUND, HTTP_METHOD_REFUSED,
    HTTP_HEAD_REFUSED, HTTP_BAD_REQUEST, HTTP_TOO_LARGE,
};

static const char *find_crlf(const char *start, const char *end)
{
    for (const char *p = start; end - p >= 2; ++p) {
        if (p[0] == '\r' && p[1] == '\n') {
            return p;
        }
    }
    return NULL;
}

static bool ascii_alnum(unsigned char byte)
{
    return (byte >= '0' && byte <= '9') || (byte >= 'A' && byte <= 'Z') ||
           (byte >= 'a' && byte <= 'z');
}

static bool http_token(unsigned char byte)
{
    return ascii_alnum(byte) || (byte && strchr("!#$%&'*+-.^_`|~", byte));
}

static bool header_is(const char *name, size_t len, const char *lowercase)
{
    if (len != strlen(lowercase)) {
        return false;
    }
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = name[i];
        if (c >= 'A' && c <= 'Z') {
            c += 'a' - 'A';
        }
        if (c != (unsigned char)lowercase[i]) {
            return false;
        }
    }
    return true;
}

static bool valid_host(const char *start, const char *end)
{
    if (start == end) {
        return false;
    }
    for (const char *p = start; p < end; ++p) {
        const unsigned char c = *p;
        if (c <= ' ' || c >= 127 || strchr("/\\?#@,", c)) {
            return false;
        }
    }
    return true;
}

static enum http_result http_classify(const char *buf, const char *end)
{
    const char *line = find_crlf(buf, end);
    if (!line) {
        return HTTP_BAD_REQUEST;
    }
    const char *method_end = buf;
    while (method_end < line && http_token(*method_end)) {
        ++method_end;
    }
    if (method_end == buf || method_end == line || *method_end != ' ') {
        return HTTP_BAD_REQUEST;
    }
    const char *target = method_end + 1;
    const char *target_end = target;
    while (target_end < line && (unsigned char)*target_end > ' ' && (unsigned char)*target_end < 127) {
        ++target_end;
    }
    if (target_end == target || line - target_end != 9 || memcmp(target_end, " HTTP/1.", 8) ||
        (target_end[8] != '0' && target_end[8] != '1')) {
        return HTTP_BAD_REQUEST;
    }
    const bool host_required = target_end[8] == '1';
    bool have_host = false;
    bool has_length = false;
    bool request_body = false;
    for (const char *field = line + 2; field < end;) {
        const char *field_end = find_crlf(field, end);
        if (!field_end) {
            return HTTP_BAD_REQUEST;
        }
        if (field == field_end) {
            break;
        }
        const char *colon = field;
        while (colon < field_end && http_token(*colon)) {
            ++colon;
        }
        if (colon == field || colon == field_end || *colon != ':') {
            return HTTP_BAD_REQUEST;
        }
        const char *value = colon + 1;
        const char *value_end = field_end;
        for (const char *p = value; p < value_end; ++p) {
            const unsigned char c = *p;
            if ((c < ' ' && c != '\t') || c == 127) {
                return HTTP_BAD_REQUEST;
            }
        }
        while (value < value_end && (*value == ' ' || *value == '\t')) {
            ++value;
        }
        while (value < value_end && (value_end[-1] == ' ' || value_end[-1] == '\t')) {
            --value_end;
        }
        const size_t name_len = colon - field;
        if (header_is(field, name_len, "host")) {
            if (have_host || !valid_host(value, value_end)) {
                return HTTP_BAD_REQUEST;
            }
            have_host = true;
        } else if (header_is(field, name_len, "upgrade")) {
            return HTTP_BAD_REQUEST;
        } else if (header_is(field, name_len, "transfer-encoding")) {
            request_body = true;
        } else if (header_is(field, name_len, "content-length")) {
            if (has_length || value == value_end) {
                return HTTP_BAD_REQUEST;
            }
            has_length = true;
            for (; value < value_end; ++value) {
                if (*value < '0' || *value > '9') {
                    return HTTP_BAD_REQUEST;
                }
                request_body |= *value != '0';
            }
        }
        field = field_end + 2;
    }
    if (host_required && !have_host) {
        return HTTP_BAD_REQUEST;
    }
    if (method_end - buf != 3 || memcmp(buf, "GET", 3)) {
        return method_end - buf == 4 && !memcmp(buf, "HEAD", 4) ? HTTP_HEAD_REFUSED : HTTP_METHOD_REFUSED;
    }
    if (request_body) {
        return HTTP_BAD_REQUEST;
    }
    if (target_end - target == 1 && *target == '/') {
        return HTTP_HOME;
    }
    if (target_end - target == sizeof("/healthz") - 1 && !memcmp(target, "/healthz", sizeof("/healthz") - 1)) {
        return HTTP_HEALTH;
    }
    return HTTP_NOT_FOUND;
}

/* Called after appending n bytes to the free part of the bounded buffer. */
static enum http_result http_consume(struct http_input *input, size_t n)
{
    size_t begin = input->used < 3 ? 0 : input->used - 3;
    input->used += n;
    for (size_t i = begin; i + 4 <= input->used; ++i) {
        if (!memcmp(input->headers + i, "\r\n\r\n", 4)) {
            return http_classify(input->headers, input->headers + i + 4);
        }
    }
    return input->used == sizeof(input->headers) ? HTTP_TOO_LARGE : HTTP_INCOMPLETE;
}

static size_t http_format(char *wire, size_t capacity, enum http_result result)
{
    const char *status;
    const char *type = "text/plain; charset=utf-8";
    const char *extra = "";
    const char *body;
    switch (result) {
    case HTTP_HOME:
        status = "200 OK";
        type = "text/html; charset=utf-8";
        body = "<!doctype html><meta charset=utf-8><title>ESP32-S3</title>"
               "<h1>ESP32-S3</h1><p>Board status: online.</p><p><a href=/healthz>Health</a></p>\n";
        break;
    case HTTP_HEALTH:
        status = "200 OK";
        type = "application/json";
        body = "{\"status\":\"ok\"}\n";
        break;
    case HTTP_NOT_FOUND:
        status = "404 Not Found";
        body = "Not found\n";
        break;
    case HTTP_METHOD_REFUSED:
    case HTTP_HEAD_REFUSED:
        status = "405 Method Not Allowed";
        extra = "Allow: GET\r\n";
        body = result == HTTP_HEAD_REFUSED ? "" : "GET only\n";
        break;
    case HTTP_BAD_REQUEST:
        status = "400 Bad Request";
        body = "Bad request\n";
        break;
    case HTTP_TOO_LARGE:
        status = "431 Request Header Fields Too Large";
        body = "Headers too large\n";
        break;
    default:
        return 0;
    }
    const int n = snprintf(wire, capacity,
                           "HTTP/1.1 %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\n"
                           "Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n"
                           "Connection: close\r\n%s\r\n%s",
                           status, type, strlen(body), extra, body);
    return n > 0 && (size_t)n < capacity ? (size_t)n : 0;
}

/* The board editor owns all echo, ANSI, editing, and the prompt. Telnet
 * handles only NVT's control and quoting layer. Never request LINEMODE. */

enum { IAC = 255, DONT = 254, DO = 253, WONT = 252, WILL = 251, SB = 250, IP = 244, SE = 240,
       ECHO = 1, SGA = 3 };
enum telnet_state { TN_DATA, TN_IAC, TN_OPTION, TN_SUBNEG, TN_SUBNEG_IAC };
enum telnet_option { TN_OFF, TN_OFFERED, TN_ON };

struct telnet {
    board_console_write_fn write;
    bool (*key)(void *, uint8_t);
    void *ctx;
    enum telnet_state state;
    enum telnet_option echo, local_sga, remote_sga;
    uint8_t verb;
    bool after_cr, output_cr;
    size_t used;
    uint8_t wire[512];
};

static bool telnet_flush(struct telnet *tn)
{
    if (tn->used && !tn->write(tn->ctx, tn->wire, tn->used)) {
        return false;
    }
    tn->used = 0;
    return true;
}

static bool telnet_queue(struct telnet *tn, const uint8_t *data, size_t len)
{
    if (len > sizeof(tn->wire) - tn->used && !telnet_flush(tn)) {
        return false;
    }
    memcpy(tn->wire + tn->used, data, len);
    tn->used += len;
    return true;
}

static bool telnet_command(struct telnet *tn, uint8_t verb, uint8_t option)
{
    const uint8_t wire[] = {IAC, verb, option};
    return telnet_queue(tn, wire, sizeof(wire));
}

static void telnet_init(struct telnet *tn, board_console_write_fn write, void *ctx,
                        bool (*key)(void *, uint8_t))
{
    *tn = (struct telnet){.write = write, .key = key, .ctx = ctx,
                          .echo = TN_OFFERED, .local_sga = TN_OFFERED, .remote_sga = TN_OFFERED};
    const uint8_t greeting[] = {IAC, WILL, ECHO, IAC, WILL, SGA, IAC, DO, SGA};
    memcpy(tn->wire, greeting, sizeof(greeting));
    tn->used = sizeof(greeting);
}

static bool telnet_option(struct telnet *tn, uint8_t code)
{
    const bool local = tn->verb == DO || tn->verb == DONT;
    const bool enable = tn->verb == DO || tn->verb == WILL;
    enum telnet_option *option = code == SGA ? (local ? &tn->local_sga : &tn->remote_sga) :
                                  code == ECHO && local ? &tn->echo : NULL;
    const enum telnet_option previous = option ? *option : TN_OFF;
    if (option) {
        *option = enable ? TN_ON : TN_OFF;
    }
    if (enable && previous == TN_OFF) {
        return telnet_command(tn, option ? (local ? WILL : DO) : (local ? WONT : DONT), code);
    }
    if (!enable && previous == TN_ON) {
        return telnet_command(tn, local ? WONT : DONT, code);
    }
    return true;
}

static bool telnet_input(struct telnet *tn, const uint8_t *data, size_t len)
{
    for (size_t i = 0; i < len; ++i) {
        const uint8_t b = data[i];
        switch (tn->state) {
        case TN_OPTION:
            tn->state = TN_DATA;
            if (!telnet_option(tn, b)) {
                return false;
            }
            continue;
        case TN_SUBNEG:
            if (b == IAC) {
                tn->state = TN_SUBNEG_IAC;
            }
            continue;
        case TN_SUBNEG_IAC:
            tn->state = b == SE ? TN_DATA : TN_SUBNEG;
            continue;
        case TN_IAC:
            tn->state = TN_DATA;
            if (b == WILL || b == WONT || b == DO || b == DONT) {
                tn->verb = b;
                tn->state = TN_OPTION;
            } else if (b == SB) {
                tn->state = TN_SUBNEG;
            } else if (b == IP && !tn->key(tn->ctx, 3)) {
                return false;
            }
            if (b != IAC) {
                continue;
            }
            break;
        case TN_DATA:
            if (b == IAC) {
                tn->state = TN_IAC;
                continue;
            }
            break;
        }
        /* Submit bare CR immediately; NVT LF/NUL after it is framing, even
         * if intervening IACs or another TCP segment separates the bytes. */
        if (tn->after_cr && (b == '\n' || b == 0)) {
            tn->after_cr = false;
            continue;
        }
        tn->after_cr = b == '\r';
        if (!tn->key(tn->ctx, tn->after_cr ? '\n' : b)) {
            return false;
        }
    }
    return true;
}

static bool telnet_output(void *ctx, const uint8_t *data, size_t len)
{
    struct telnet *tn = ctx;
    for (size_t i = 0; i < len; ++i) {
        const uint8_t b = data[i];
        if (tn->output_cr) {
            const uint8_t cr[] = {'\r', b == '\n' ? '\n' : 0};
            tn->output_cr = false;
            if (!telnet_queue(tn, cr, sizeof(cr))) {
                return false;
            }
            if (b == '\n') {
                continue;
            }
        }
        if (b == '\r') {
            tn->output_cr = true;
        } else {
            const uint8_t char_bytes[] = {b, IAC};
            if (!telnet_queue(tn, char_bytes, b == IAC ? 2U : 1U)) {
                return false;
            }
        }
    }
    return true;
}

/* A pending CR may span editor writes but must not stall behind the next key. */
static bool telnet_drain(struct telnet *tn)
{
    if (tn->output_cr) {
        const uint8_t cr[] = {'\r', 0};
        tn->output_cr = false;
        if (!telnet_queue(tn, cr, sizeof(cr))) {
            return false;
        }
    }
    return telnet_flush(tn);
}

#ifndef TAIL_SERVICES_PROTOCOL_TEST
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>

#include "board_context.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "lwip/netif.h"
#include "lwip/sockets.h"

#define HTTP_PORT 80
#define TELNET_PORT 23
#define RAW_ATT_TIMEOUT_MS 1000U
#define RAW_SOCKET_TIMEOUT_US INT64_C(2000000)
#define RAW_UPLOAD_IDLE_TIMEOUT_US INT64_C(5000000)
#define RAW_CHUNK 512
#define RAW_POLL_US 10000
#define HTTP_HEADER_TIMEOUT_US INT64_C(3000000)
#define SERVICE_POLL_US 50000
#define SERVICE_RETRY_MS 500
/* The Telnet worker also owns the admin editor and scan/peer replies. */
#define SERVICE_STACK 8192
#define TAG "tail_services"

struct service_policy {
    uint32_t vpn, peer, generation;
    const tail_services_raw_bridge_t *bridge;
};

struct wg_interface {
    uint32_t vpn;
    uintptr_t identity;
    char name[NETIF_NAMESIZE];
    uint8_t index;
};

struct service_client {
    int fd;
    uint32_t generation;
};

struct shell_client {
    struct service_client io;
    board_console_t console;
    board_admin_session_t admin;
    struct telnet telnet;
};

struct raw_stream {
    int listener;
    struct service_client io;
    const tail_services_raw_bridge_t *bridge;
    uintptr_t session;
    uint32_t binding;
    int64_t retry_after, send_deadline, upload_deadline;
    uint8_t upload[RAW_CHUNK], download[RAW_CHUNK];
    size_t up_offset, up_len, submitted, down_offset, down_len;
    bool peer_eof;
};

static portMUX_TYPE policy_lock = portMUX_INITIALIZER_UNLOCKED;
static struct service_policy policy;
static TaskHandle_t worker;
static bool worker_starting;
static uint32_t bound_generation, bound_policy, next_bound_generation;
static uint16_t listening_port;

static uint32_t tail_ip_or_zero(uint32_t ip)
{
    return (ip & UINT32_C(0xffc00000)) == UINT32_C(0x64400000) ? ip : 0;
}

static bool policy_ready(const struct service_policy *p)
{
    return p->vpn && p->peer && p->vpn != p->peer;
}

static struct service_policy get_policy(void)
{
    portENTER_CRITICAL(&policy_lock);
    const struct service_policy p = policy;
    portEXIT_CRITICAL(&policy_lock);
    return p;
}

uint32_t tail_services_raw_generation(void)
{
    portENTER_CRITICAL(&policy_lock);
    const uint32_t generation = bound_policy == policy.generation ? bound_generation : 0;
    portEXIT_CRITICAL(&policy_lock);
    return generation;
}

uint16_t tail_services_raw_listening(void)
{
    portENTER_CRITICAL(&policy_lock);
    const uint16_t port = bound_generation && bound_policy == policy.generation ? listening_port : 0;
    portEXIT_CRITICAL(&policy_lock);
    return port;
}

static void publish_listening_port(uint16_t port)
{
    portENTER_CRITICAL(&policy_lock);
    listening_port = port;
    portEXIT_CRITICAL(&policy_lock);
}

static void publish_bound_generation(uint32_t policy_generation)
{
    portENTER_CRITICAL(&policy_lock);
    bound_policy = policy_generation;
    if (policy_generation && !++next_bound_generation) ++next_bound_generation;
    bound_generation = policy_generation ? next_bound_generation : 0;
    portEXIT_CRITICAL(&policy_lock);
}

static bool generation_live(uint32_t generation)
{
    return get_policy().generation == generation;
}

/* Microlink's WireGuard netif is not an esp_netif object. Resolve it on the
 * lwIP core by type/name and exact IP, and reject even a down interface with
 * the same index. SO_BINDTODEVICE is an index filter (not a pointer filter). */
static esp_err_t find_wg_on_core(void *ctx)
{
    struct wg_interface *result = ctx;
    struct netif *match = NULL;
    const uint32_t vpn_network = htonl(result->vpn);
    for (struct netif *n = netif_list; n; n = n->next) {
        if (n->name[0] != 'w' || n->name[1] != 'g' || !netif_is_up(n) || !netif_is_link_up(n) ||
            ip4_addr_get_u32(netif_ip4_addr(n)) != vpn_network || !n->state || !n->output) {
            continue;
        }
        if (match) {
            return ESP_ERR_INVALID_STATE;
        }
        match = n;
    }
    if (!match || netif_get_index(match) == NETIF_NO_INDEX) {
        return ESP_ERR_NOT_FOUND;
    }
    const uint8_t index = netif_get_index(match);
    for (struct netif *n = netif_list; n; n = n->next) {
        if (n != match && netif_get_index(n) == index) {
            return ESP_ERR_INVALID_STATE;
        }
    }
    if (!netif_index_to_name(index, result->name) || netif_find(result->name) != match) {
        return ESP_ERR_INVALID_STATE;
    }
    result->identity = (uintptr_t)match;
    result->index = index;
    return ESP_OK;
}

static bool get_wg(uint32_t vpn, struct wg_interface *out)
{
    *out = (struct wg_interface){.vpn = vpn};
    return vpn && esp_netif_tcpip_exec(find_wg_on_core, out) == ESP_OK;
}

static bool same_wg(const struct wg_interface *a, const struct wg_interface *b)
{
    return a->identity == b->identity && a->index == b->index && a->vpn == b->vpn &&
           !strcmp(a->name, b->name);
}

static void close_fd(int *fd)
{
    if (*fd >= 0) {
        close(*fd);
        *fd = -1;
    }
}

static bool nonblocking_socket(int fd)
{
    /* lwIP also uses SO_SNDTIMEO to limit FIN allocation retries on close. */
    const struct timeval timeout = {.tv_usec = 100000};
    return setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) == 0 &&
           fcntl(fd, F_SETFL, O_NONBLOCK) == 0;
}

static int bind_service(const struct wg_interface *wg, uint16_t port)
{
#if defined(SO_BINDTODEVICE)
    const struct sockaddr_in local = {.sin_family = AF_INET, .sin_port = htons(port),
                                      .sin_addr.s_addr = htonl(wg->vpn)};
    struct ifreq device = {0};
    memcpy(device.ifr_name, wg->name, sizeof(wg->name));
    const int reuse = 1;
    int fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (fd >= 0 && (!nonblocking_socket(fd) ||
                    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse)) < 0 ||
                    setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, &device, sizeof(device)) < 0 ||
                    bind(fd, (const struct sockaddr *)&local, sizeof(local)) < 0)) {
        close_fd(&fd);
    }
    return fd;
#else
    /* Never fall back to an address-only bind on a different lwIP build. */
    (void)wg;
    (void)port;
    return -1;
#endif
}

static bool open_services(const struct wg_interface *wg, uint32_t generation, int *http, int *shell)
{
    *http = bind_service(wg, HTTP_PORT);
    *shell = bind_service(wg, TELNET_PORT);
    struct wg_interface check;
    if (*http >= 0 && *shell >= 0 && get_wg(wg->vpn, &check) && same_wg(wg, &check) &&
        generation_live(generation) && listen(*http, 2) == 0 && listen(*shell, 2) == 0) {
        return true;
    }
    close_fd(http);
    close_fd(shell);
    return false;
}

static bool send_bytes(struct service_client *io, const uint8_t *bytes, size_t len)
{
    while (len) {
        if (!generation_live(io->generation)) {
            return false;
        }
        const ssize_t n = send(io->fd, bytes, len, MSG_DONTWAIT);
        if (n <= 0) {
            return false; /* Disconnect on stalled output; do not drop bytes and continue. */
        }
        bytes += n;
        len -= n;
    }
    return true;
}

static bool send_shell(void *ctx, const uint8_t *bytes, size_t len)
{
    struct shell_client *shell = ctx;
    return send_bytes(&shell->io, bytes, len);
}

static bool feed_shell(void *ctx, uint8_t byte)
{
    struct shell_client *shell = ctx;
    return generation_live(shell->io.generation) && board_console_feed(&shell->console, &byte, 1);
}

static bool transient_recv(void)
{
    return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR;
}

static bool receive_http(struct service_client *io, struct http_input *in, int64_t deadline)
{
    const ssize_t n = recv(io->fd, in->headers + in->used, sizeof(in->headers) - in->used, MSG_DONTWAIT);
    if (esp_timer_get_time() >= deadline || !generation_live(io->generation)) {
        return false;
    }
    if (n <= 0) {
        return n < 0 && transient_recv();
    }
    const enum http_result result = http_consume(in, (size_t)n);
    if (result == HTTP_INCOMPLETE) {
        return true;
    }
    char wire[512];
    const size_t len = http_format(wire, sizeof(wire), result);
    (void)send_bytes(io, (const uint8_t *)wire, len);
    return false;
}

static bool receive_shell(struct shell_client *shell)
{
    uint8_t data[128];
    const ssize_t n = recv(shell->io.fd, data, sizeof(data), MSG_DONTWAIT);
    if (n <= 0) return n < 0 && transient_recv();
    const bool ok = telnet_input(&shell->telnet, data, (size_t)n) && telnet_drain(&shell->telnet);
    board_secret_clear(data, sizeof(data));
    if (ok) board_admin_ack(&shell->admin);
    return ok;
}

static void close_shell(struct shell_client *shell)
{
    if (shell->io.fd < 0) return;
    close_fd(&shell->io.fd);
    board_secret_clear(&shell->admin, sizeof(shell->admin));
    board_secret_clear(&shell->console, sizeof(shell->console));
}

static int accept_peer(int listener, const struct service_policy *p, bool busy)
{
    struct sockaddr_in peer = {0};
    socklen_t len = sizeof(peer);
    int fd = accept(listener, (struct sockaddr *)&peer, &len);
    const int no_delay = 1;
    /* The TCP handshake may finish for another tunnel member, but no shell
     * greeting, parser, or other application bytes are exposed to that peer. */
    if (fd >= 0 && (!nonblocking_socket(fd) || busy || !generation_live(p->generation) ||
                    len != sizeof(peer) || peer.sin_family != AF_INET || ntohl(peer.sin_addr.s_addr) != p->peer ||
                    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &no_delay, sizeof(no_delay)) != 0)) {
        close_fd(&fd);
    }
    return fd;
}

static void close_raw(struct raw_stream *raw)
{
    if (raw->listener >= 0) publish_listening_port(0);
    if (raw->session) raw->bridge->stop(raw->session);
    close_fd(&raw->io.fd);
    close_fd(&raw->listener);
    raw->bridge = NULL;
    raw->session = 0;
    raw->binding = 0;
    raw->up_offset = raw->up_len = raw->submitted = raw->down_offset = raw->down_len = 0;
    raw->send_deadline = raw->upload_deadline = 0;
    raw->peer_eof = false;
    memset(raw->upload, 0, sizeof(raw->upload));
    memset(raw->download, 0, sizeof(raw->download));
}

static bool raw_live(const struct raw_stream *raw)
{
    return raw->session && raw->bridge->session() == raw->session;
}

static void open_raw(struct raw_stream *raw, const struct service_policy *p, const struct wg_interface *wg)
{
    const uintptr_t session = p->bridge ? p->bridge->session() : 0;
    if (session != raw->session && raw->session) close_raw(raw);
    if (!session || raw->listener >= 0 || esp_timer_get_time() < raw->retry_after) return;
    const uint32_t binding = tail_services_raw_generation();
    const uint16_t port = binding ? p->bridge->port(session, binding) : 0;
    if (!port || port == HTTP_PORT || port == TELNET_PORT) return;
    int fd = bind_service(wg, port);
    struct wg_interface check;
    if (fd >= 0 && generation_live(p->generation) && get_wg(p->vpn, &check) && same_wg(wg, &check) &&
        p->bridge->session() == session && listen(fd, 1) == 0) {
        raw->bridge = p->bridge;
        raw->session = session;
        raw->binding = binding;
        raw->listener = fd;
        publish_listening_port(port);
    } else {
        close_fd(&fd);
        raw->retry_after = esp_timer_get_time() + SERVICE_RETRY_MS * INT64_C(1000);
    }
}

static bool raw_client_live(const struct raw_stream *raw)
{
    return raw_live(raw) && generation_live(raw->io.generation) &&
           raw->binding == tail_services_raw_generation();
}

/* At most one socket read/send and one new ATT operation per pass. After
 * orderly EOF, only the already buffered upload and download may drain. */
static bool pump_raw(struct raw_stream *raw, bool socket_readable, bool socket_writable)
{
    const tail_services_raw_bridge_t *bridge = raw->bridge;
    if (!raw_client_live(raw)) return false;
    if (raw->up_offset < raw->up_len) {
        if (esp_timer_get_time() >= raw->upload_deadline) return false;
        /* Observe EOF or a socket error during ATT backpressure without
         * consuming more TCP bytes while the upload slice is occupied. */
        uint8_t byte;
        const ssize_t n = recv(raw->io.fd, &byte, 1, MSG_DONTWAIT | MSG_PEEK);
        if (n < 0 && !transient_recv()) return false;
        if (n == 0) raw->peer_eof = true;
    }
    if (raw->submitted) {
        const int n = bridge->poll(raw->session);
        if (n < 0 || (n > 0 && (size_t)n != raw->submitted)) return false;
        if (n > 0) {
            raw->submitted = 0;
            raw->up_offset += n;
            raw->upload_deadline = esp_timer_get_time() + RAW_UPLOAD_IDLE_TIMEOUT_US;
        }
    }
    if (!raw->peer_eof && raw->up_offset == raw->up_len && socket_readable) {
        const ssize_t n = recv(raw->io.fd, raw->upload, sizeof(raw->upload), MSG_DONTWAIT);
        if (n < 0 && !transient_recv()) return false;
        if (n == 0) raw->peer_eof = true;
        if (n > 0) {
            raw->up_offset = 0;
            raw->up_len = n;
            raw->upload_deadline = esp_timer_get_time() + RAW_UPLOAD_IDLE_TIMEOUT_US;
        }
    }
    if (!raw->submitted && raw->up_offset < raw->up_len) {
        if (!raw_client_live(raw)) return false;
        const int64_t left_ms = (raw->upload_deadline - esp_timer_get_time()) / INT64_C(1000);
        if (left_ms <= 0) return false;
        const uint32_t timeout = left_ms < RAW_ATT_TIMEOUT_MS ? (uint32_t)left_ms : RAW_ATT_TIMEOUT_MS;
        const size_t remaining = raw->up_len - raw->up_offset;
        const int n = bridge->submit(raw->session, raw->upload + raw->up_offset, remaining, timeout);
        if (n < 0 || (size_t)n > remaining) return false;
        raw->submitted = n;
    }
    if (!raw_client_live(raw)) return false;
    if (raw->down_offset == raw->down_len) {
        if (raw->peer_eof) return raw->up_offset < raw->up_len;
        const int n = bridge->read(raw->session, raw->download, sizeof(raw->download), 0);
        if (n < 0 || (size_t)n > sizeof(raw->download)) return false;
        if (n == 0) return true;
        raw->down_offset = 0;
        raw->down_len = n;
        raw->send_deadline = esp_timer_get_time() + RAW_SOCKET_TIMEOUT_US;
        socket_writable = true; /* optimistic first nonblocking send */
    }
    if (!raw_client_live(raw)) return false;
    if (esp_timer_get_time() >= raw->send_deadline) {
        if (!raw->peer_eof) return false;
        /* A blocked download must not cut short the buffered upload at EOF. */
        raw->down_offset = raw->down_len;
        return raw->up_offset < raw->up_len;
    }
    if (socket_writable) {
        const ssize_t n = send(raw->io.fd, raw->download + raw->down_offset,
                               raw->down_len - raw->down_offset, MSG_DONTWAIT);
        if (n == 0 || (n < 0 && !transient_recv())) return false;
        if (n > 0) raw->down_offset += n;
    }
    return !raw->peer_eof || raw->up_offset < raw->up_len || raw->down_offset < raw->down_len;
}

static int watch_fd(int fd, int max, fd_set *readable)
{
    if (fd >= 0) {
        FD_SET(fd, readable);
    }
    return fd > max ? fd : max;
}

static void service_worker(void *arg)
{
    (void)arg;
    int http = -1, telnet = -1;
    struct service_client web = {.fd = -1};
    struct shell_client shell = {.io.fd = -1};
    struct raw_stream raw = {.listener = -1, .io.fd = -1};
    struct http_input input;
    struct wg_interface active = {0};
    uint32_t running_generation = 0;
    int64_t deadline = 0;
    bool bind_warning = false;
    for (;;) {
        const struct service_policy p = get_policy();
        struct wg_interface wg;
        const bool usable = policy_ready(&p) && get_wg(p.vpn, &wg);
        if (!usable || running_generation != p.generation || !same_wg(&active, &wg)) {
            publish_bound_generation(0);
            close_raw(&raw);
            close_fd(&http);
            close_fd(&telnet);
            close_fd(&web.fd);
            close_shell(&shell);
        }
        if (!usable) {
            ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(SERVICE_RETRY_MS));
            continue;
        }
        if (http < 0) {
            if (!open_services(&wg, p.generation, &http, &telnet)) {
                if (!bind_warning) {
                    ESP_LOGW(TAG, "WireGuard interface binding failed; services remain disabled");
                    bind_warning = true;
                }
                ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(SERVICE_RETRY_MS));
                continue;
            }
            bind_warning = false;
            active = wg;
            running_generation = p.generation;
            publish_bound_generation(running_generation);
            ESP_LOGI(TAG, "Tailnet Telnet/HTTP listeners ready");
        }
        open_raw(&raw, &p, &active);

        fd_set readable, writable;
        FD_ZERO(&readable);
        FD_ZERO(&writable);
        int max = watch_fd(http, -1, &readable);
        max = watch_fd(telnet, max, &readable);
        max = watch_fd(web.fd, max, &readable);
        max = watch_fd(shell.io.fd, max, &readable);
        max = watch_fd(raw.listener, max, &readable);
        if (!raw.peer_eof && raw.up_offset == raw.up_len) max = watch_fd(raw.io.fd, max, &readable);
        if (raw.down_offset < raw.down_len) max = watch_fd(raw.io.fd, max, &writable);
        struct timeval wait = {.tv_usec = raw.io.fd >= 0 ? RAW_POLL_US : SERVICE_POLL_US};
        const int rc = select(max + 1, &readable, &writable, NULL, &wait);
        if (rc < 0) {
            if (errno != EINTR) {
                publish_bound_generation(0);
                close_fd(&http);
                close_fd(&telnet);
                close_fd(&web.fd);
                close_shell(&shell);
                close_raw(&raw);
            }
            continue;
        }
        if (web.fd >= 0 && esp_timer_get_time() >= deadline) {
            close_fd(&web.fd);
        }
        if ((!rc && raw.io.fd < 0 && shell.io.fd < 0) || !generation_live(p.generation) ||
            !get_wg(p.vpn, &wg) || !same_wg(&active, &wg)) {
            continue;
        }
        /* Recheck the live WireGuard instance after select, before releasing
         * anything to clients. One owner's FDs are never closed cross-task. */
        if (web.fd >= 0 && FD_ISSET(web.fd, &readable) && !receive_http(&web, &input, deadline)) {
            close_fd(&web.fd);
        }
        if (shell.io.fd >= 0 &&
            ((FD_ISSET(shell.io.fd, &readable) && !receive_shell(&shell)) ||
             !board_admin_poll(&shell.admin, &shell.console) || !telnet_drain(&shell.telnet))) {
            close_shell(&shell);
        }
        if (FD_ISSET(http, &readable)) {
            const int fd = accept_peer(http, &p, web.fd >= 0);
            if (fd >= 0) {
                web = (struct service_client){.fd = fd, .generation = p.generation};
                input.used = 0;
                deadline = esp_timer_get_time() + HTTP_HEADER_TIMEOUT_US;
            }
        }
        if (FD_ISSET(telnet, &readable)) {
            const int fd = accept_peer(telnet, &p, shell.io.fd >= 0);
            if (fd >= 0) {
                shell.io = (struct service_client){.fd = fd, .generation = p.generation};
                telnet_init(&shell.telnet, send_shell, &shell, feed_shell);
                board_console_init(&shell.console, telnet_output, &shell.telnet, BOARD_CONSOLE_AUTHORIZED_TAILNET,
                                   &board_shared, &board_hooks, &shell.admin);
                if (!board_console_prompt(&shell.console) || !telnet_drain(&shell.telnet)) {
                    close_shell(&shell);
                }
            }
        }
        if (raw.io.fd >= 0 && !pump_raw(&raw, rc > 0 && FD_ISSET(raw.io.fd, &readable),
                                      rc > 0 && FD_ISSET(raw.io.fd, &writable))) {
            close_raw(&raw);
        }
        if (raw.listener >= 0 && rc > 0 && FD_ISSET(raw.listener, &readable)) {
            int fd = accept_peer(raw.listener, &p, raw.io.fd >= 0);
            if (fd >= 0 && !raw_live(&raw)) {
                close_fd(&fd);
            }
            if (fd >= 0) {
                raw.io = (struct service_client){.fd = fd, .generation = p.generation};
            }
        }
    }
}

static void change_policy(uint32_t ip, bool is_peer)
{
    ip = tail_ip_or_zero(ip);
    portENTER_CRITICAL(&policy_lock);
    uint32_t *field = is_peer ? &policy.peer : &policy.vpn;
    const bool changed = *field != ip;
    if (changed) {
        *field = ip;
        if (!++policy.generation) ++policy.generation;
    }
    TaskHandle_t notify = changed ? worker : NULL;
    const bool start = !worker && !worker_starting && policy_ready(&policy);
    if (start) {
        worker_starting = true;
    }
    portEXIT_CRITICAL(&policy_lock);
    if (notify) {
        xTaskNotifyGive(notify);
    }
    if (start) {
        TaskHandle_t task = NULL;
        if (xTaskCreate(service_worker, TAG, SERVICE_STACK, NULL, 4, &task) != pdPASS) {
            ESP_LOGE(TAG, "Could not allocate Tailnet service task; services remain disabled");
        }
        portENTER_CRITICAL(&policy_lock);
        worker = task;
        worker_starting = false;
        portEXIT_CRITICAL(&policy_lock);
    }
}

void tail_services_configure(uint32_t allowed_peer_host_ip)
{
    change_policy(allowed_peer_host_ip, true);
}

void tail_services_update(uint32_t vpn_host_ip)
{
    change_policy(vpn_host_ip, false);
}

void tail_services_set_raw_bridge(const tail_services_raw_bridge_t *bridge)
{
    if (bridge && (!bridge->session || !bridge->port || !bridge->stop || !bridge->read || !bridge->submit || !bridge->poll)) {
        bridge = NULL;
    }
    portENTER_CRITICAL(&policy_lock);
    const bool changed = policy.bridge != bridge;
    if (changed) {
        policy.bridge = bridge;
        if (!++policy.generation) ++policy.generation;
    }
    TaskHandle_t notify = changed ? worker : NULL;
    portEXIT_CRITICAL(&policy_lock);
    if (notify) {
        xTaskNotifyGive(notify);
    }
}
#endif /* !TAIL_SERVICES_PROTOCOL_TEST */
