/* SPDX-License-Identifier: Apache-2.0 */
#include "board_network.h"
#include "board_network_commands.h"
#include "board_context.h"
#include "dx32_bridge.h"
#include "gatt_tunnel.h"
#include "lan_shell.h"
#include "provision.h"
#include "tail_services.h"

#include <errno.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include "sdkconfig.h"
#include "esp_check.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_netif_sntp.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "lwip/def.h"
#include "microlink.h"
#include "microlink_board_enrollment.h"
#include "microlink_board_peers.h"
#include "nvs.h"
#include "nvs_flash.h"

#ifdef CONFIG_ML_ENABLE_CONFIG_HTTPD
#error "Board networking requires MicroLink's HTTP configuration and NVS overrides disabled"
#endif

#define TAG "board-network"
#define REQUEST_LIMIT 4
#define SCAN_LIMIT 12
#define SCAN_REPORT_LIMIT 2
#define PEER_LIMIT 8
#define RETRY_US INT64_C(5000000)
#define SCAN_TIMEOUT_US INT64_C(15000000)
#define SCAN_REPORT_TTL_US INT64_C(30000000)
#define MIN_TLS_TIME ((time_t)1700000000)

/* The network task alone controls the drivers and owns live credentials.
 * Callbacks and consoles publish/copy bounded data, never call a driver under lock. */
static portMUX_TYPE mailbox_lock = portMUX_INITIALIZER_UNLOCKED;
static TaskHandle_t worker;
static esp_netif_t *sta_netif;
static _Atomic uint32_t sta_ip, tail_ip;
static _Atomic bool legacy_wifi_accepted;
static bool legacy_tail_accepted;

enum request_kind { NATIVE, LEGACY_WIFI, LEGACY_TAIL, WIFI_SCAN };
struct request {
    enum request_kind kind;
    union {
        board_net_request_t native;
        struct board_wifi_provision wifi;
        struct board_tail_provision tail;
        uint32_t scan_ticket;
    } args;
};
static struct request requests[REQUEST_LIMIT];
static unsigned request_head, request_count;
/* Canonical authority including accepted yet-to-be-applied requests. A
 * console can pin hidden input without waiting for the network task. */
static char requested_server[64];
static uint32_t last_scan_ticket, scan_ticket;
static unsigned scan_result_slot;
static bool scan_ack;

struct radio_events {
    bool associated;
    wifi_auth_mode_t auth;
    uint8_t bssid[6];
    esp_netif_ip_info_t ip;
    unsigned reason, scan_serial;
    uint32_t scan_status;
};
static struct radio_events radio;

struct wifi_report {
    const char *state, *operation, *scan;
    esp_err_t error;
    unsigned reason, scanned, shown;
    esp_netif_ip_info_t ip;
    int rssi;
    unsigned channel;
    wifi_auth_mode_t auth;
    uint8_t ssid[33];
};
struct scan_ap {
    uint8_t ssid[32];
    int8_t rssi;
    uint8_t channel;
    wifi_auth_mode_t auth;
};
/* Reserve space on admission; expire abandoned reports to free their slots. */
static struct scan_report {
    uint32_t ticket;
    int64_t expires;
    const char *outcome;
    unsigned shown, total;
    struct scan_ap aps[SCAN_LIMIT];
} scan_reports[SCAN_REPORT_LIMIT];
struct head_report {
    const char *state;
    uint32_t ip, allowed_peer;
    bool want_up, key_staged, changes_pending;
    char server[64];
};
static struct wifi_report wifi_report = {.state = "not configured", .scan = "not requested"};
static struct head_report head_report = {.state = "down"};
static struct microlink_board_peer observed_peers[ML_BOARD_PEER_REPORT_LIMIT];
static size_t observed_count, observed_total;
static microlink_t *peer_source;
static bool peer_snapshot_current;

struct station_config { uint8_t ssid[33], password[64]; };
struct controller_config { char url[64], key[96]; };
struct scan { uint32_t ticket; bool active; unsigned serial; int64_t deadline; };
struct network {
    struct station_config wifi;
    struct controller_config staged, live;
    char identity_server[64], peer_server[64];
    uint32_t allowed_peer, live_peer;
    microlink_t *client;
    bool wifi_wanted, wifi_started, sntp_started, lan_announced;
    bool head_wanted, head_stop_failed;
    int64_t next_wifi, next_head;
    struct scan scan;
    bool scan_draining;
    unsigned scan_drain_serial;
    struct wifi_report wifi_status;
    const char *head_state;
};

uint32_t board_sta_address(void) { return atomic_load(&sta_ip); }
uint32_t board_tail_address(void) { return atomic_load(&tail_ip); }
bool board_wifi_provisioned(void) { return atomic_load(&legacy_wifi_accepted); }

static int post_request(struct request *r)
{
    const bool scan = r->kind == WIFI_SCAN;
    const int64_t now = scan ? esp_timer_get_time() : 0;
    portENTER_CRITICAL(&mailbox_lock);
    unsigned slot = 0;
    if (scan) {
        while (slot < SCAN_REPORT_LIMIT && scan_reports[slot].ticket && scan_reports[slot].expires > now) ++slot;
    }
    const bool busy = !worker || request_count == REQUEST_LIMIT || (scan && (scan_ticket || slot == SCAN_REPORT_LIMIT)) ||
        (r->kind == LEGACY_WIFI && atomic_load(&legacy_wifi_accepted)) ||
        (r->kind == LEGACY_TAIL && legacy_tail_accepted);
    const bool key = r->kind == NATIVE && r->args.native.command == BOARD_NET_HEAD_KEY &&
                     r->args.native.value[0];
    const int rc = busy ? -EBUSY :
                   scan && last_scan_ticket == UINT32_MAX ? -EOVERFLOW :
                   key && !requested_server[0] ? -ENOENT :
                   key && strcmp(r->args.native.key_server, requested_server) ? -ECANCELED : 0;
    /* Never recycle a session's ticket within one boot. */
    TaskHandle_t notify = rc ? NULL : worker;
    if (!rc) {
        if (scan) {
            r->args.scan_ticket = scan_ticket = ++last_scan_ticket;
            scan_result_slot = slot;
            scan_reports[slot].ticket = 0;
            scan_ack = false;
        }
        requests[(request_head + request_count) % REQUEST_LIMIT] = *r;
        ++request_count;
        if (r->kind == LEGACY_WIFI) atomic_store(&legacy_wifi_accepted, true);
        if (r->kind == LEGACY_TAIL) {
            legacy_tail_accepted = true;
            memcpy(requested_server, r->args.tail.login_server, sizeof(requested_server));
        } else if (r->kind == NATIVE && r->args.native.command == BOARD_NET_HEAD_URL) {
            memcpy(requested_server, r->args.native.value, sizeof(requested_server));
        }
    }
    portEXIT_CRITICAL(&mailbox_lock);
    if (notify) xTaskNotifyGive(notify);
    return rc;
}

static bool take_request(struct request *r)
{
    portENTER_CRITICAL(&mailbox_lock);
    const bool available = request_count != 0;
    if (available) {
        *r = requests[request_head];
        board_secret_clear(&requests[request_head], sizeof(*r));
        request_head = (request_head + 1) % REQUEST_LIMIT;
        --request_count;
    }
    portEXIT_CRITICAL(&mailbox_lock);
    return available;
}

int board_submit_wifi_frame(const char *hex, size_t n)
{
    struct request r = {.kind = LEGACY_WIFI};
    const int err = board_decode_wifi(hex, n, CONFIG_BOARD_WIFI_SSID, &r.args.wifi) ? post_request(&r) : -EINVAL;
    board_secret_clear(&r, sizeof(r));
    return err;
}

static bool controller_url(const char *url, char out[64]);

int board_submit_tail_frame(const char *hex, size_t n)
{
    struct request r = {.kind = LEGACY_TAIL};
    char canonical[64];
    int err = -EINVAL;
    if (board_decode_tail(hex, n, &r.args.tail) && controller_url(r.args.tail.login_server, canonical)) {
        memcpy(r.args.tail.login_server, canonical, sizeof(canonical));
        err = post_request(&r);
    }
    board_secret_clear(&r, sizeof(r));
    return err;
}

static bool dns_alnum(unsigned char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
}

/* HTTPS authority only. Normalize DNS case and default port so equivalent
 * spellings cannot accidentally select a separate identity/policy binding. */
static bool controller_url(const char *url, char out[64])
{
    size_t n = strnlen(url, 64);
    if (n <= 8 || n >= 64 || strncmp(url, "https://", 8)) return false;
    size_t i = 8, label = 0;
    for (; i < n && url[i] != ':'; ++i) {
        if (url[i] == '.') {
            if (!label || !dns_alnum(url[i - 1])) return false;
            label = 0;
        } else {
            if (!dns_alnum(url[i]) && !(label && url[i] == '-')) return false;
            ++label;
        }
    }
    if (!label || !dns_alnum(url[i - 1])) return false;
    const size_t host_end = i;
    unsigned port = 443;
    if (i < n) {
        const size_t digits = n - i - 1;
        if (!digits || digits > 5) return false;
        port = 0;
        while (++i < n) {
            if (url[i] < '0' || url[i] > '9') return false;
            port = port * 10 + (unsigned)(url[i] - '0');
        }
        if (!port || port > 65535) return false;
    }
    memset(out, 0, 64);
    for (i = 0; i < host_end; ++i) {
        const char c = url[i];
        out[i] = c >= 'A' && c <= 'Z' ? (char)(c + 'a' - 'A') : c;
    }
    if (port != 443) (void)snprintf(out + host_end, 64 - host_end, ":%u", port);
    return true;
}

static const char *auth_name(wifi_auth_mode_t auth)
{
    switch (auth) {
    case WIFI_AUTH_OPEN: return "open";
    case WIFI_AUTH_WEP: return "WEP";
    case WIFI_AUTH_WPA_PSK: return "WPA-PSK";
    case WIFI_AUTH_WPA2_PSK: return "WPA2-PSK";
    case WIFI_AUTH_WPA_WPA2_PSK: return "WPA/WPA2-PSK";
    case WIFI_AUTH_WPA2_ENTERPRISE: return "WPA2-Enterprise";
    case WIFI_AUTH_WPA3_PSK: return "WPA3-SAE";
    case WIFI_AUTH_WPA2_WPA3_PSK: return "WPA2/WPA3-Personal";
    case WIFI_AUTH_OWE: return "OWE";
    default: return "other";
    }
}

/* out has capacity 4*max+3 bytes. Strings are never interpreted as terminal
 * control sequences, including SSIDs/hostnames supplied by another device. */
static void quote_name(char *out, const void *bytes, size_t max)
{
    static const char hex[] = "0123456789abcdef";
    const uint8_t *in = bytes;
    *out++ = '"';
    for (size_t i = 0; i < max && in[i]; ++i) {
        const uint8_t c = in[i];
        if (c < 32 || c > 126) {
            *out++ = '\\'; *out++ = 'x'; *out++ = hex[c >> 4]; *out++ = hex[c & 15];
        } else {
            if (c == '\\' || c == '"') *out++ = '\\';
            *out++ = (char)c;
        }
    }
    *out++ = '"';
    *out = 0;
}

static void wifi_status(board_net_line_fn emit, void *ctx)
{
    portENTER_CRITICAL(&mailbox_lock);
    const struct wifi_report s = wifi_report;
    const bool scan = scan_ticket != 0;
    portEXIT_CRITICAL(&mailbox_lock);
    char line[216], name[4 * 32 + 3];
    quote_name(name, s.ssid, 32);
    (void)snprintf(line, sizeof(line), "Wi-Fi: %s; SSID=%s", s.state, name);
    emit(ctx, line);
    if (s.ip.ip.addr) {
        char ip[16], mask[16], gateway[16];
        microlink_ip_to_str(lwip_ntohl(s.ip.ip.addr), ip);
        microlink_ip_to_str(lwip_ntohl(s.ip.netmask.addr), mask);
        microlink_ip_to_str(lwip_ntohl(s.ip.gw.addr), gateway);
        (void)snprintf(line, sizeof(line), "IPv4=%s netmask=%s gateway=%s channel=%u RSSI=%d dBm auth=%s",
                       ip, mask, gateway, s.channel, s.rssi, auth_name(s.auth));
        emit(ctx, line);
    }
    if (s.error || s.reason) {
        (void)snprintf(line, sizeof(line), "Last Wi-Fi result: %s (%s); disconnect reason=%u",
                       s.operation ? s.operation : "association", esp_err_to_name(s.error), s.reason);
        emit(ctx, line);
    }
    (void)snprintf(line, sizeof(line), "Scan: %s%s; last result %u/%u shown",
                   scan ? "pending: " : "", s.scan, s.shown, s.scanned);
    emit(ctx, line);
}

static void head_status(board_net_line_fn emit, void *ctx)
{
    portENTER_CRITICAL(&mailbox_lock);
    const struct head_report s = head_report;
    portEXIT_CRITICAL(&mailbox_lock);
    char line[224];
    (void)snprintf(line, sizeof(line), "Headscale: %s; requested=%s; server=%s; auth key=%s%s",
                   s.state, s.want_up ? "up" : "down", s.server[0] ? s.server : "not set",
                   s.key_staged ? "set" : "not set", s.changes_pending ? "; changes staged: reconnect to apply" : "");
    emit(ctx, line);
    if (s.ip) {
        char ip[16], peer[16];
        microlink_ip_to_str(s.ip, ip);
        microlink_ip_to_str(s.allowed_peer, peer);
        (void)snprintf(line, sizeof(line), "Tailnet IPv4=%s; legacy listener policy=%s",
                       ip, s.allowed_peer && s.allowed_peer != s.ip ? peer : "closed");
        emit(ctx, line);
    }
}

static void head_peers(board_net_line_fn emit, void *ctx)
{
    struct microlink_board_peer peers[ML_BOARD_PEER_REPORT_LIMIT];
    portENTER_CRITICAL(&mailbox_lock);
    const size_t count = observed_count, total = observed_total;
    const bool current = peer_snapshot_current;
    memcpy(peers, observed_peers, count * sizeof(*peers));
    portEXIT_CRITICAL(&mailbox_lock);
    if (!count) {
        emit(ctx, current ? "No known Tailnet peers" : "No Tailnet peers observed in the current session");
        return;
    }
    char line[364];
    (void)snprintf(line, sizeof(line), "Known Tailnet peers (%zu/%zu shown; control state last reported):", count, total);
    emit(ctx, line);
    for (size_t i = 0; i < count; ++i) {
        const struct microlink_board_peer *p = &peers[i];
        char ip[16], name[4 * sizeof(p->name) + 3], derp_home[8] = "unknown";
        microlink_ip_to_str(p->ip, ip);
        quote_name(name, p->name, sizeof(p->name));
        if (p->derp_home) (void)snprintf(derp_home, sizeof(derp_home), "%u", (unsigned)p->derp_home);
        (void)snprintf(line, sizeof(line), "%s %s control=%s DISCO-direct=%s DERP-home=%s%s", ip, name,
                       !p->online_known ? "unknown" : (p->online ? "online" : "offline"),
                       p->disco_direct ? "trusted" : "unconfirmed", derp_home,
                       p->derp_fallback ? "; DERP fallback requested" : "");
        emit(ctx, line);
    }
}

int board_network_command(const board_net_request_t *request, board_net_line_fn emit, void *ctx)
{
    if (!request) return -EINVAL;
    struct request r = {.kind = NATIVE};
    r.args.native.command = request->command;
    switch (request->command) {
    case BOARD_NET_WIFI_STATUS:
    case BOARD_NET_HEAD_STATUS:
    case BOARD_NET_HEAD_PEERS:
        if (!emit) return -EINVAL;
        if (request->command == BOARD_NET_WIFI_STATUS) wifi_status(emit, ctx);
        else if (request->command == BOARD_NET_HEAD_STATUS) head_status(emit, ctx);
        else head_peers(emit, ctx);
        return 0;
    case BOARD_NET_WIFI_CONNECT: {
        const size_t ssid = strnlen(request->ssid, sizeof(request->ssid));
        const size_t pass = strnlen(request->value, sizeof(request->value));
        if (!ssid || ssid > 32 || (pass && (pass < 8 || pass > 63))) return -EINVAL;
        memcpy(r.args.native.ssid, request->ssid, ssid);
        memcpy(r.args.native.value, request->value, pass);
        break;
    }
    case BOARD_NET_HEAD_URL:
        if (!controller_url(request->value, r.args.native.value)) return -EINVAL;
        break;
    case BOARD_NET_HEAD_KEY_TARGET: {
        if (!emit) return -EINVAL;
        char server[sizeof(requested_server)];
        portENTER_CRITICAL(&mailbox_lock);
        memcpy(server, requested_server, sizeof(server));
        portEXIT_CRITICAL(&mailbox_lock);
        if (!server[0]) return -ENOENT;
        emit(ctx, server);
        return 0;
    }
    case BOARD_NET_HEAD_KEY: {
        const size_t len = strnlen(request->value, sizeof(request->value));
        if (len >= sizeof(request->value) ||
            (len && !controller_url(request->key_server, r.args.native.key_server))) return -EINVAL;
        for (size_t i = 0; i < len; ++i) {
            const unsigned char c = request->value[i];
            if (c < 33 || c > 126) return -EINVAL;
        }
        memcpy(r.args.native.value, request->value, len);
        break;
    }
    case BOARD_NET_WIFI_DISCONNECT:
    case BOARD_NET_WIFI_RECONNECT:
    case BOARD_NET_HEAD_UP:
    case BOARD_NET_HEAD_DOWN:
    case BOARD_NET_HEAD_RECONNECT:
        break;
    default:
        return -EINVAL;
    }
    const int rc = post_request(&r);
    board_secret_clear(&r, sizeof(r));
    return rc;
}

int board_network_scan_request(uint32_t *ticket)
{
    if (!ticket) return -EINVAL;
    struct request r = {.kind = WIFI_SCAN};
    const int rc = post_request(&r);
    if (!rc) *ticket = r.args.scan_ticket;
    return rc;
}

void board_network_scan_acknowledged(uint32_t ticket)
{
    portENTER_CRITICAL(&mailbox_lock);
    TaskHandle_t notify = ticket && ticket == scan_ticket && !scan_ack ? worker : NULL;
    if (notify) scan_ack = true;
    portEXIT_CRITICAL(&mailbox_lock);
    if (notify) xTaskNotifyGive(notify);
}

bool board_network_scan_report(uint32_t ticket, board_net_line_fn emit, void *ctx)
{
    if (!ticket) return true;
    struct scan_report result;
    bool ready = false;
    const int64_t now = esp_timer_get_time();
    portENTER_CRITICAL(&mailbox_lock);
    const bool pending = ticket == scan_ticket;
    for (unsigned i = 0; i < SCAN_REPORT_LIMIT; ++i) {
        struct scan_report *s = &scan_reports[i];
        if (ticket != s->ticket) continue;
        ready = s->expires > now && emit;
        if (ready) result = *s;
        s->ticket = 0;
        break;
    }
    portEXIT_CRITICAL(&mailbox_lock);
    if (!ready) return !pending;

    char line[220];
    for (unsigned i = 0; i < result.shown; ++i) {
        const struct scan_ap *ap = &result.aps[i];
        char name[4 * sizeof(ap->ssid) + 3];
        quote_name(name, ap->ssid, sizeof(ap->ssid));
        (void)snprintf(line, sizeof(line), "Wi-Fi AP %s RSSI=%d dBm channel=%u auth=%s",
                       name, (int)ap->rssi, (unsigned)ap->channel, auth_name(ap->auth));
        emit(ctx, line);
    }
    (void)snprintf(line, sizeof(line), "Wi-Fi scan: %s; %u/%u APs shown", result.outcome, result.shown, result.total);
    emit(ctx, line);
    return true;
}

static void wifi_event(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    (void)arg;
    portENTER_CRITICAL(&mailbox_lock);
    if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
        const ip_event_got_ip_t *event = data;
        if (event->esp_netif == sta_netif && radio.associated) radio.ip = event->ip_info;
    } else if (base == IP_EVENT && id == IP_EVENT_STA_LOST_IP) {
        radio.ip = (esp_netif_ip_info_t){0};
    } else if (base == WIFI_EVENT) {
        if (id == WIFI_EVENT_STA_CONNECTED) {
            const wifi_event_sta_connected_t *event = data;
            radio.associated = true;
            radio.auth = event->authmode;
            memcpy(radio.bssid, event->bssid, sizeof(radio.bssid));
            radio.ip = (esp_netif_ip_info_t){0};
            radio.reason = 0;
        } else if (id == WIFI_EVENT_STA_DISCONNECTED || id == WIFI_EVENT_STA_STOP) {
            radio.associated = false;
            radio.ip = (esp_netif_ip_info_t){0};
            if (id == WIFI_EVENT_STA_DISCONNECTED) {
                const wifi_event_sta_disconnected_t *event = data;
                radio.reason = event->reason;
            }
        } else if (id == WIFI_EVENT_SCAN_DONE) {
            const wifi_event_sta_scan_done_t *event = data;
            radio.scan_status = event->status;
            ++radio.scan_serial;
        }
    }
    TaskHandle_t notify = worker;
    portEXIT_CRITICAL(&mailbox_lock);
    if (notify) xTaskNotifyGive(notify);
}

static struct radio_events radio_status(void)
{
    portENTER_CRITICAL(&mailbox_lock);
    const struct radio_events s = radio;
    portEXIT_CRITICAL(&mailbox_lock);
    return s;
}

void board_network_copy_peers(microlink_t *client, const struct microlink_board_peer *peers,
                              size_t count, size_t total)
{
    if (count > ML_BOARD_PEER_REPORT_LIMIT) count = ML_BOARD_PEER_REPORT_LIMIT;
    portENTER_CRITICAL(&mailbox_lock);
    if (client && client == peer_source) {
        observed_count = count;
        observed_total = total;
        memcpy(observed_peers, peers, count * sizeof(*peers));
        peer_snapshot_current = true;
    }
    portEXIT_CRITICAL(&mailbox_lock);
}

static void peer_observer_source(microlink_t *source)
{
    portENTER_CRITICAL(&mailbox_lock);
    peer_source = source;
    observed_count = observed_total = 0;
    peer_snapshot_current = false;
    portEXIT_CRITICAL(&mailbox_lock);
}

static void publish_status(struct network *n)
{
    struct head_report s = {
        .state = n->head_state, .ip = board_tail_address(), .allowed_peer = n->live_peer,
        .want_up = n->head_wanted, .key_staged = n->staged.key[0] != 0,
        .changes_pending = n->head_wanted && (strcmp(n->live.url, n->staged.url) || strcmp(n->live.key, n->staged.key)),
    };
    memcpy(s.server, n->staged.url, sizeof(s.server));
    portENTER_CRITICAL(&mailbox_lock);
    wifi_report = n->wifi_status;
    head_report = s;
    portEXIT_CRITICAL(&mailbox_lock);
}

static void notice_address(const char *prefix, uint32_t ip, const char *suffix)
{
    char addr[16], text[64];
    microlink_ip_to_str(ip, addr);
    (void)snprintf(text, sizeof(text), "%s%s%s\r\n", prefix, addr, suffix);
    board_usb_notice(text);
}

static void tail_address(uint32_t ip)
{
    const uint32_t previous = atomic_exchange(&tail_ip, ip);
    tail_services_update(ip);
    if (ip && ip != previous) notice_address("BOARD TAILNET address ", ip, "");
}

static void station_address(struct network *n, uint32_t ip)
{
    const uint32_t previous = atomic_exchange(&sta_ip, ip);
    if (previous != ip) {
        n->lan_announced = false;
        if (previous && ip && n->client) (void)microlink_rebind(n->client);
    }
    if (lan_shell_update(ip) && ip && !n->lan_announced) {
        notice_address("BOARD TLS ready ", ip, ":2323");
        n->lan_announced = true;
    }
}

static void head_clear_attempt_key(struct network *n)
{
    if (!strcmp(n->live.url, n->staged.url) && !strcmp(n->live.key, n->staged.key))
        board_secret_clear(n->staged.key, sizeof(n->staged.key));
    board_secret_clear(n->live.key, sizeof(n->live.key));
}

static bool head_stop(struct network *n)
{
    tail_address(0);
    tail_services_configure(0);
    n->live_peer = 0;
    peer_observer_source(NULL);
    if (!n->client) return true;
    n->head_state = "stopping";
    publish_status(n);
    if (microlink_stop(n->client) != ESP_OK) {
        /* destroy() returns void and deliberately skips freeing a timed-out
         * instance. Retain the handle and backing strings; no second client
         * may start against global keys, peer cache and sockets. */
        n->head_stop_failed = true;
        n->head_state = "stop timed out; retry down or restart the board";
        return false;
    }
    if (microlink_board_auth_state(n->client) != ML_BOARD_AUTH_PENDING) head_clear_attempt_key(n);
    microlink_destroy(n->client);
    n->client = NULL;
    n->head_stop_failed = false;
    return true;
}

static bool head_identity_available(struct network *n, const struct controller_config *cfg)
{
    if (cfg->key[0]) return true;
    const esp_err_t err = microlink_board_find_enrollment(cfg->url);
    if (err == ESP_OK) return true;
    n->head_state = err == ESP_ERR_NVS_NOT_FOUND ?
        "no enrolled identity for this server; set a PreAuthKey with headscale authkey" :
        "could not read saved identity; check NVS";
    return false;
}

static void head_up(struct network *n)
{
    if (n->head_wanted || n->head_stop_failed) return;
    if (!n->staged.url[0]) {
        n->head_state = "set an HTTPS login-server before up";
        return;
    }
    if (!head_identity_available(n, &n->staged)) return;
    if (n->identity_server[0] && strcmp(n->identity_server, n->staged.url)) {
        n->head_state = "identity already used with another login-server this boot";
        return;
    }
    board_secret_clear(&n->live, sizeof(n->live));
    n->live = n->staged;
    n->head_wanted = true;
    n->next_head = 0;
}

static const char *head_state_name(microlink_state_t state)
{
    switch (state) {
    case ML_STATE_IDLE: return "idle; use headscale reconnect";
    case ML_STATE_WIFI_WAIT: return "starting";
    case ML_STATE_CONNECTING: return "connecting to server";
    case ML_STATE_REGISTERING: return "registering";
    case ML_STATE_CONNECTED: return "connected";
    case ML_STATE_RECONNECTING: return "reconnecting to server";
    case ML_STATE_ERROR: return "client error; check server and auth key";
    default: return "unknown";
    }
}

static void head_progress(struct network *n, bool sta, int64_t now)
{
    if (!n->head_wanted || n->head_stop_failed) return;
    if (!sta || time(NULL) < MIN_TLS_TIME) {
        if (n->client && !head_stop(n)) return;
        n->head_state = sta ? "waiting for SNTP clock (TLS requires valid time)" : "waiting for Wi-Fi IPv4";
        return;
    }
    if (n->client) {
        const microlink_board_auth_t auth = microlink_board_auth_state(n->client);
        if (auth == ML_BOARD_AUTH_ENROLLED || auth == ML_BOARD_AUTH_NOT_SAVED) {
            /* The coordinator dropped its borrowed key pointer before publishing this. */
            head_clear_attempt_key(n);
        }
        if (auth == ML_BOARD_AUTH_EXPIRED || auth == ML_BOARD_AUTH_REJECTED || microlink_restart_requested(n->client)) {
            const bool keyed = n->live.key[0] != 0;
            n->head_wanted = false;
            if (head_stop(n)) {
                board_secret_clear(&n->live, sizeof(n->live));
                n->head_state = auth == ML_BOARD_AUTH_REJECTED ?
                    (keyed ? "registration rejected; set a new PreAuthKey with headscale authkey" :
                             "saved identity rejected; set a PreAuthKey with headscale authkey") :
                    "node key expired; set a PreAuthKey with headscale authkey";
            }
            return;
        }
        /* Pinned scalar accessors read aligned, volatile fields. Only the
         * owner reads these and the console sees only its copied report. */
        const microlink_state_t state = microlink_get_state(n->client);
        n->head_state = state == ML_STATE_CONNECTED && auth == ML_BOARD_AUTH_NOT_SAVED ?
                        "connected; enrollment could not be saved to NVS" : head_state_name(state);
        tail_address(state == ML_STATE_CONNECTED ? microlink_get_vpn_ip(n->client) : 0);
        return;
    }
    if (now < n->next_head) return;
    if (!head_identity_available(n, &n->live)) {
        n->head_wanted = false;
        board_secret_clear(&n->live, sizeof(n->live));
        return;
    }
    n->next_head = now + RETRY_US;
    const microlink_config_t cfg = {
        .auth_key = n->live.key, .device_name = CONFIG_BOARD_TAILNET_NAME,
        .ctrl_host = n->live.url, .enable_derp = true, .enable_stun = true, .enable_disco = true,
        .derp_tls_verify = true, .max_peers = PEER_LIMIT,
        .netcheck_override_enabled = true, .netcheck_override_threshold_ms = 10,
    };
    n->client = microlink_init(&cfg);
    if (!n->client) {
        n->head_state = "client init failed; retrying";
        return;
    }
    memcpy(n->identity_server, n->live.url, sizeof(n->identity_server));
    peer_observer_source(n->client);
    if (microlink_start(n->client) != ESP_OK) {
        if (head_stop(n)) n->head_state = "client start failed; retrying";
        return;
    }
    n->live_peer = !strcmp(n->live.url, n->peer_server) ? n->allowed_peer : 0;
    tail_services_configure(n->live_peer);
    n->head_state = "starting";
}

static void finish_scan(struct network *n, const char *outcome, unsigned shown, unsigned total,
                        const struct scan_ap *aps)
{
    n->wifi_status.scan = outcome;
    n->wifi_status.scanned = total;
    n->wifi_status.shown = shown;
    const int64_t expires = esp_timer_get_time() + SCAN_REPORT_TTL_US;
    portENTER_CRITICAL(&mailbox_lock);
    struct scan_report *s = &scan_reports[scan_result_slot];
    s->ticket = n->scan.ticket;
    s->expires = expires;
    s->outcome = outcome;
    s->shown = shown;
    s->total = total;
    if (shown) memcpy(s->aps, aps, shown * sizeof(*aps));
    scan_ticket = 0;
    scan_ack = false;
    wifi_report = n->wifi_status;
    portEXIT_CRITICAL(&mailbox_lock);
    n->scan = (struct scan){0};
}

static void scan_results(struct network *n, struct radio_events s)
{
    uint16_t total = 0;
    unsigned shown = 0;
    struct scan_ap records[SCAN_LIMIT];
    const char *outcome = "complete";
    if (s.scan_status || esp_wifi_scan_get_ap_num(&total) != ESP_OK) {
        outcome = "failed";
    } else {
        for (; shown < total && shown < SCAN_LIMIT; ++shown) {
            wifi_ap_record_t ap;
            if (esp_wifi_scan_get_ap_record(&ap) != ESP_OK) { outcome = "incomplete"; break; }
            records[shown] = (struct scan_ap){.rssi = ap.rssi, .channel = ap.primary, .auth = ap.authmode};
            memcpy(records[shown].ssid, ap.ssid, sizeof(records[shown].ssid));
        }
    }
    (void)esp_wifi_clear_ap_list();
    finish_scan(n, outcome, shown, total, records);
}

static bool station_start(struct network *n)
{
    if (n->wifi_started) return true;
    const esp_err_t rc = esp_wifi_start();
    n->wifi_status.operation = "start STA";
    n->wifi_status.error = rc;
    n->wifi_started = rc == ESP_OK;
    return n->wifi_started;
}

static void stop_active_scan(struct network *n)
{
    /* ESP-IDF v5.5.4 delivers SCAN_DONE asynchronously for a stopped
     * nonblocking scan. Keep its serial barrier after finishing the ticket,
     * including if natural completion raced with the stop request. */
    n->scan_drain_serial = n->scan.serial;
    n->scan_draining = true;
    if (radio_status().scan_serial == n->scan_drain_serial) (void)esp_wifi_scan_stop();
}

static void scan_progress(struct network *n, int64_t now)
{
    if (n->scan_draining && radio_status().scan_serial != n->scan_drain_serial) {
        (void)esp_wifi_clear_ap_list();
        n->scan_draining = false;
    }
    if (!n->scan.ticket) return;
    portENTER_CRITICAL(&mailbox_lock);
    const bool acknowledged = n->scan.ticket == scan_ticket && scan_ack;
    portEXIT_CRITICAL(&mailbox_lock);
    if (!acknowledged) {
        if (now >= n->scan.deadline) finish_scan(n, "not acknowledged", 0, 0, NULL);
        return;
    }
    if (n->scan_draining) {
        /* Do not guess that the old event was lost or start a new scan on
         * expiry. Report the wait failure without lifting the barrier. */
        if (now >= n->scan.deadline) finish_scan(n, "previous scan completion not received", 0, 0, NULL);
        else n->wifi_status.scan = "waiting for previous scan completion";
        return;
    }
    if (n->scan.active) {
        const struct radio_events s = radio_status();
        if (s.scan_serial != n->scan.serial) scan_results(n, s);
        else if (now >= n->scan.deadline) {
            stop_active_scan(n);
            finish_scan(n, "timed out", 0, 0, NULL);
        }
        return;
    }
    if (!station_start(n)) {
        finish_scan(n, "could not start STA radio", 0, 0, NULL);
        return;
    }
    n->scan.serial = radio_status().scan_serial;
    const esp_err_t rc = esp_wifi_scan_start(NULL, false);
    if (rc == ESP_OK) {
        n->scan.active = true;
        n->scan.deadline = now + SCAN_TIMEOUT_US;
        n->wifi_status.scan = "scanning";
    } else if (rc == ESP_ERR_WIFI_STATE && now < n->scan.deadline) {
        /* IDF disallows scanning during association. Defer, rather than
         * disconnecting the station or restarting the driver. */
        n->wifi_status.scan = "waiting for STA association attempt";
    } else {
        n->wifi_status.operation = "start scan";
        n->wifi_status.error = rc;
        finish_scan(n, "could not start scan", 0, 0, NULL);
    }
}

static bool station_reset(struct network *n, bool connect)
{
    n->wifi_wanted = false;
    station_address(n, 0);
    n->wifi_status.ip = (esp_netif_ip_info_t){0};
    n->wifi_status.state = connect ? "reconfiguring" : "disconnecting";
    tail_address(0);
    publish_status(n);
    if (n->scan.ticket) {
        /* Stop the scan explicitly before stopping STA: only scan_stop has
         * the documented scan completion event needed for the barrier. */
        if (n->scan.active) stop_active_scan(n);
        finish_scan(n, "cancelled by Wi-Fi control request", 0, 0, NULL);
    }
    if (n->wifi_started) {
        const esp_err_t rc = esp_wifi_stop();
        if (rc != ESP_OK && rc != ESP_ERR_WIFI_NOT_STARTED) {
            n->wifi_status.operation = "stop STA";
            n->wifi_status.error = rc;
            n->wifi_status.state = "STA stop failed; retry wifi disconnect";
            (void)head_stop(n);
            return false;
        }
        n->wifi_started = false;
    }
    portENTER_CRITICAL(&mailbox_lock);
    radio.associated = false;
    radio.ip = (esp_netif_ip_info_t){0};
    radio.reason = 0;
    portEXIT_CRITICAL(&mailbox_lock);
    (void)esp_wifi_clear_ap_list();
    (void)head_stop(n);
    n->wifi_status.error = ESP_OK;
    n->wifi_status.reason = 0;
    if (!connect) {
        n->wifi_status.state = "disconnected (auto-retry disabled)";
        return true;
    }
    if (!n->wifi.ssid[0]) {
        n->wifi_status.state = "not configured; use wifi connect";
        return false;
    }
    wifi_config_t cfg = {.sta = {
        .threshold.authmode = n->wifi.password[0] ? WIFI_AUTH_WPA2_PSK : WIFI_AUTH_OPEN,
        .pmf_cfg = {.capable = true}, .sae_pwe_h2e = WPA3_SAE_PWE_BOTH,
    }};
    memcpy(cfg.sta.ssid, n->wifi.ssid, sizeof(cfg.sta.ssid));
    memcpy(cfg.sta.password, n->wifi.password, sizeof(cfg.sta.password));
    const esp_err_t rc = esp_wifi_set_config(WIFI_IF_STA, &cfg);
    board_secret_clear(&cfg, sizeof(cfg));
    if (rc != ESP_OK) {
        n->wifi_status.operation = "set STA config";
        n->wifi_status.error = rc;
        n->wifi_status.state = "STA config failed; use wifi reconnect";
        return false;
    }
    n->wifi_wanted = true;
    n->next_wifi = 0;
    return true;
}

static bool station_expected_auth(const struct station_config *cfg, wifi_auth_mode_t mode)
{
    if (!cfg->password[0]) return mode == WIFI_AUTH_OPEN;
    /* The driver enforces the WPA2 threshold. The AP can advertise mixed
     * WPA/WPA2 even when the station uses WPA2. Reject WPA-only APs. */
    return mode == WIFI_AUTH_WPA2_PSK || mode == WIFI_AUTH_WPA_WPA2_PSK ||
           mode == WIFI_AUTH_WPA3_PSK || mode == WIFI_AUTH_WPA2_WPA3_PSK;
}

static void station_progress(struct network *n, int64_t now)
{
    if (!n->wifi_wanted) return;
    struct wifi_report *s = &n->wifi_status;
    wifi_ap_record_t ap;
    const struct radio_events event = radio_status();
    const size_t len = strnlen((const char *)n->wifi.ssid, 32);
    if (n->wifi_started && event.associated && esp_wifi_sta_get_ap_info(&ap) == ESP_OK &&
        !memcmp(ap.bssid, event.bssid, sizeof(event.bssid)) &&
        !memcmp(ap.ssid, n->wifi.ssid, len) && ap.ssid[len] == 0) {
        if (!station_expected_auth(&n->wifi, event.auth) || !station_expected_auth(&n->wifi, ap.authmode)) {
            (void)station_reset(n, false);
            s->state = "AP security does not match credentials; retry with wifi connect";
            return;
        }
        s->ip = event.ip;
        s->rssi = ap.rssi;
        s->channel = ap.primary;
        s->auth = ap.authmode;
        s->state = s->ip.ip.addr ? "connected" : "associated; waiting for DHCP";
        s->error = ESP_OK;
        s->reason = 0;
    } else {
        s->ip = (esp_netif_ip_info_t){0};
        s->reason = event.reason;
        s->state = s->reason ? "association lost/failed; auto-retrying" : "connecting";
        if (!n->scan.ticket && now >= n->next_wifi) {
            n->next_wifi = now + RETRY_US;
            if (station_start(n)) {
                s->operation = "associate";
                s->error = esp_wifi_connect();
            }
        }
    }
    station_address(n, lwip_ntohl(s->ip.ip.addr));
}

static void wifi_replace(struct network *n, const void *ssid, const void *password)
{
    board_secret_clear(&n->wifi, sizeof(n->wifi));
    memcpy(n->wifi.ssid, ssid, sizeof(n->wifi.ssid));
    memcpy(n->wifi.password, password, sizeof(n->wifi.password));
    memcpy(n->wifi_status.ssid, n->wifi.ssid, sizeof(n->wifi_status.ssid));
    (void)station_reset(n, true);
}

static void handle_request(struct network *n, const struct request *r, int64_t now)
{
    if (r->kind == WIFI_SCAN) {
        n->scan = (struct scan){.ticket = r->args.scan_ticket, .deadline = now + SCAN_TIMEOUT_US};
        n->wifi_status.scan = "queued";
        return;
    }
    if (r->kind == LEGACY_WIFI) {
        lan_shell_configure(r->args.wifi.lan_psk);
        wifi_replace(n, r->args.wifi.ssid, r->args.wifi.password);
        return;
    }
    if (r->kind == LEGACY_TAIL) {
        memcpy(n->staged.url, r->args.tail.login_server, sizeof(n->staged.url));
        board_secret_clear(n->staged.key, sizeof(n->staged.key));
        memcpy(n->staged.key, r->args.tail.auth_key, sizeof(n->staged.key));
        n->allowed_peer = r->args.tail.allowed_peer;
        memcpy(n->peer_server, n->staged.url, sizeof(n->peer_server));
        n->head_wanted = false;
        if (head_stop(n)) head_up(n);
        return;
    }
    const board_net_request_t *q = &r->args.native;
    switch (q->command) {
    case BOARD_NET_WIFI_CONNECT: wifi_replace(n, q->ssid, q->value); break;
    case BOARD_NET_WIFI_DISCONNECT: (void)station_reset(n, false); break;
    case BOARD_NET_WIFI_RECONNECT: (void)station_reset(n, true); break;
    case BOARD_NET_HEAD_URL:
        if (strcmp(n->staged.url, q->value)) {
            board_secret_clear(n->staged.key, sizeof(n->staged.key));
            memcpy(n->staged.url, q->value, sizeof(n->staged.url));
        }
        break;
    case BOARD_NET_HEAD_KEY:
        /* Mailbox admission already verifies the target against the order of
         * queued URL and key requests. Keep the owner boundary fail closed. */
        if (q->value[0] && strcmp(n->staged.url, q->key_server)) break;
        board_secret_clear(n->staged.key, sizeof(n->staged.key));
        memcpy(n->staged.key, q->value, sizeof(n->staged.key));
        break;
    case BOARD_NET_HEAD_DOWN:
        n->head_wanted = false;
        if (head_stop(n)) {
            board_secret_clear(&n->live, sizeof(n->live));
            n->head_state = "down";
        }
        break;
    case BOARD_NET_HEAD_RECONNECT:
        n->head_wanted = false;
        if (head_stop(n)) head_up(n);
        break;
    case BOARD_NET_HEAD_UP:
        head_up(n);
        break;
    default: break;
    }
}

static void network_task(void *unused)
{
    (void)unused;
    struct network n = {.wifi_status = {.state = "not configured", .scan = "not requested"},
                        .head_state = "down"};
    for (;;) {
        struct request r;
        for (unsigned i = 0; i < REQUEST_LIMIT && take_request(&r); ++i) {
            handle_request(&n, &r, esp_timer_get_time());
            board_secret_clear(&r, sizeof(r));
        }
        const int64_t now = esp_timer_get_time();
        scan_progress(&n, now);
        station_progress(&n, now);
        const bool sta = board_sta_address() != 0;
        if (sta && !n.sntp_started && time(NULL) < MIN_TLS_TIME) {
            esp_sntp_config_t sntp = ESP_NETIF_SNTP_DEFAULT_CONFIG("pool.ntp.org");
            n.sntp_started = esp_netif_sntp_init(&sntp) == ESP_OK;
        }
        head_progress(&n, sta, now);
        publish_status(&n);
        (void)ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(250));
    }
}

esp_err_t board_network_start(void)
{
    static const tail_services_raw_bridge_t raw = {
        .session = dx32_bridge_session, .port = gatt_tunnel_port, .stop = dx32_bridge_stop_for,
        .read = dx32_bridge_read_for, .submit = gatt_tunnel_tx_submit, .poll = gatt_tunnel_tx_poll,
    };
    tail_services_set_raw_bridge(&raw);
    /* Never erase NVS on failure: that would also remove enrolled identity. */
    ESP_RETURN_ON_ERROR(nvs_flash_init(), TAG, "nvs_flash_init");
    ESP_RETURN_ON_ERROR(esp_netif_init(), TAG, "esp_netif_init");
    ESP_RETURN_ON_ERROR(esp_event_loop_create_default(), TAG, "create event loop");
    sta_netif = esp_netif_create_default_wifi_sta();
    if (!sta_netif) return ESP_ERR_NO_MEM;
    ESP_RETURN_ON_ERROR(esp_event_handler_register(IP_EVENT, ESP_EVENT_ANY_ID, wifi_event, NULL), TAG, "IP events");
    ESP_RETURN_ON_ERROR(esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, wifi_event, NULL), TAG, "Wi-Fi events");
    wifi_init_config_t init = WIFI_INIT_CONFIG_DEFAULT();
    ESP_RETURN_ON_ERROR(esp_wifi_init(&init), TAG, "esp_wifi_init");
    ESP_RETURN_ON_ERROR(esp_wifi_set_storage(WIFI_STORAGE_RAM), TAG, "select RAM-only Wi-Fi credentials");
    ESP_RETURN_ON_ERROR(esp_wifi_set_mode(WIFI_MODE_STA), TAG, "select station mode");
    /* Avoid raw server RegisterResponse text in logs: a server can echo a
     * submitted credential. Publish the vendor's state via headscale status. */
    esp_log_level_set("ml_coord", ESP_LOG_NONE);
    TaskHandle_t task = NULL;
    if (xTaskCreate(network_task, "board_network", 8192, NULL, 5, &task) != pdPASS) return ESP_ERR_NO_MEM;
    portENTER_CRITICAL(&mailbox_lock);
    worker = task;
    portEXIT_CRITICAL(&mailbox_lock);
    return ESP_OK;
}
