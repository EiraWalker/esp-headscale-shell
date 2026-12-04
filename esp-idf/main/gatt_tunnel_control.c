/* SPDX-License-Identifier: Apache-2.0 */
#include "gatt_tunnel_control.h"
#include "ble_console.h"
#include "gatt_tunnel.h"
#include "tail_services.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "host/ble_hs.h"
#include "nimble/nimble_port.h"
#include "nvs.h"

#define NVS_NAMESPACE "gatt_tunnel"
#define NVS_KEY "profile_v1"
#define STORE_RANDOM 1U
#define STORE_RETRY 2U
#define RETRY_INITIAL_US INT64_C(1000000)
#define RETRY_MAX_US INT64_C(30000000)
#define SCAN_DURATION_MS 4000
#define SCAN_WATCHDOG_US INT64_C(6000000)
#define SCAN_CAPACITY 12

/* Fixed octet layout; no native bool, padding, addresses in flight, or keys. */
struct stored_profile {
    char address[18], service[GATT_TUNNEL_UUID_TEXT_SIZE], tx[GATT_TUNNEL_UUID_TEXT_SIZE],
         rx[GATT_TUNNEL_UUID_TEXT_SIZE];
    uint8_t port_hi, port_lo, flags;
};

static struct {
    gatt_tunnel_config_t config;
    bool saved, retry, enabled, starting, stopping, was_ready;
    uint32_t binding;
    int64_t next_attempt, backoff;
} control;

struct scan_entry { ble_addr_t address; int8_t rssi; };
static struct {
    uintptr_t epoch;
    int64_t deadline;
    bool running, started, valid, truncated;
    unsigned count, cancel_errors;
    int result;
    struct scan_entry entries[SCAN_CAPACITY];
} scan;
static portMUX_TYPE scan_lock = portMUX_INITIALIZER_UNLOCKED;
static struct ble_npl_event scan_work;
static bool scan_initialized;

static int reply(board_console_t *console, const char *line, int result)
{
    return board_console_write(console, line) && board_console_write(console, "\r\n") ? result : -EIO;
}

static int save_profile(board_console_t *console, const gatt_tunnel_config_t *cfg, bool retry, const char *failure)
{
    struct stored_profile record = {.port_hi = cfg->port >> 8, .port_lo = cfg->port,
        .flags = (cfg->random_address ? STORE_RANDOM : 0) | (retry ? STORE_RETRY : 0)};
    memcpy(record.address, cfg->address, sizeof(record.address));
    memcpy(record.service, cfg->service, sizeof(record.service));
    memcpy(record.tx, cfg->tx, sizeof(record.tx));
    memcpy(record.rx, cfg->rx, sizeof(record.rx));
    nvs_handle_t nvs;
    if (nvs_open(NVS_NAMESPACE, NVS_READWRITE, &nvs) != ESP_OK) return reply(console, failure, -EIO);
    const esp_err_t set_result = nvs_set_blob(nvs, NVS_KEY, &record, sizeof(record));
    const bool saved = set_result == ESP_OK && nvs_commit(nvs) == ESP_OK;
    nvs_close(nvs);
    if (saved) return 0;

    switch (set_result) {
    case ESP_ERR_NVS_NOT_INITIALIZED:
    case ESP_ERR_NVS_INVALID_HANDLE:
    case ESP_ERR_NVS_READ_ONLY:
    case ESP_ERR_NVS_INVALID_NAME:
    case ESP_ERR_NVS_NOT_ENOUGH_SPACE:
    case ESP_ERR_NVS_VALUE_TOO_LONG:
        return reply(console, failure, -EIO);
    default:
        /* REMOVE_FAILED can leave the new blob visible after NVS reinit.
         * Other storage errors, including a failed commit after a successful
         * set, do not guarantee rollback either. */
        return reply(console, "BLE save uncertain; running settings unchanged. "
            "After reboot, run ble status before arming; new settings may have loaded", -EIO);
    }
}

void board_gatt_control_init(void)
{
    /* Boot never restores a USB arm, even when retry policy is saved. */
    control.config = (gatt_tunnel_config_t){0};
    control.saved = control.retry = control.enabled = control.starting = control.stopping = control.was_ready = false;
    control.binding = 0;
    control.next_attempt = 0;
    control.backoff = RETRY_INITIAL_US;
    nvs_handle_t nvs;
    if (nvs_open(NVS_NAMESPACE, NVS_READONLY, &nvs) != ESP_OK) return;
    struct stored_profile record;
    size_t size = sizeof(record);
    const esp_err_t result = nvs_get_blob(nvs, NVS_KEY, &record, &size);
    nvs_close(nvs);
    if (result != ESP_OK || size != sizeof(record) || (record.flags & ~(STORE_RANDOM | STORE_RETRY))) return;
    gatt_tunnel_config_t cfg = {.port = (uint16_t)record.port_hi << 8 | record.port_lo,
        .random_address = (record.flags & STORE_RANDOM) != 0};
    memcpy(cfg.address, record.address, sizeof(cfg.address));
    memcpy(cfg.service, record.service, sizeof(cfg.service));
    memcpy(cfg.tx, record.tx, sizeof(cfg.tx));
    memcpy(cfg.rx, record.rx, sizeof(cfg.rx));
    if (gatt_tunnel_validate(&cfg)) {
        control.config = cfg;
        control.retry = (record.flags & STORE_RETRY) != 0;
        control.saved = true;
    }
}

static bool scan_running(void)
{
    portENTER_CRITICAL(&scan_lock);
    const bool running = scan.running;
    portEXIT_CRITICAL(&scan_lock);
    return running;
}

/* NimBLE host context only. Its terminal discovery event or successful
 * cancellation ends radio ownership. A cancel request alone is not enough. */
static void scan_finish(int result)
{
    portENTER_CRITICAL(&scan_lock);
    scan.running = false;
    scan.valid = true;
    scan.result = result;
    portEXIT_CRITICAL(&scan_lock);
    ble_console_radio_release();
}

static int scan_event(struct ble_gap_event *event, void *arg)
{
    portENTER_CRITICAL(&scan_lock);
    if (!scan.running || (uintptr_t)arg != scan.epoch) {
        portEXIT_CRITICAL(&scan_lock);
        return 0;
    }
    if (event->type == BLE_GAP_EVENT_DISC) {
        const ble_addr_t *address = &event->disc.addr;
        if (address->type == BLE_ADDR_PUBLIC || address->type == BLE_ADDR_RANDOM) {
            unsigned i;
            for (i = 0; i < scan.count; ++i) {
                const ble_addr_t *known = &scan.entries[i].address;
                if (known->type == address->type && !memcmp(known->val, address->val, sizeof(known->val))) break;
            }
            if (i < SCAN_CAPACITY) {
                scan.entries[i] = (struct scan_entry){*address, event->disc.rssi};
                if (i == scan.count) ++scan.count;
            } else {
                scan.truncated = true;
            }
        }
    }
    const int64_t deadline = scan.deadline;
    portEXIT_CRITICAL(&scan_lock);
    if (event->type == BLE_GAP_EVENT_DISC_COMPLETE) {
        scan_finish(esp_timer_get_time() >= deadline ? -ETIMEDOUT : event->disc_complete.reason);
    }
    return 0;
}

static void run_scan(struct ble_npl_event *event)
{
    (void)event;
    portENTER_CRITICAL(&scan_lock);
    const bool running = scan.running;
    const bool started = scan.started;
    const uintptr_t epoch = scan.epoch;
    const int64_t deadline = scan.deadline;
    if (running) scan.started = true;
    portEXIT_CRITICAL(&scan_lock);
    if (!running) return;
    if (!started) {
        uint8_t own_type;
        const struct ble_gap_disc_params params = {.passive = 1, .filter_duplicates = 1};
        if (esp_timer_get_time() >= deadline) {
            scan_finish(-ETIMEDOUT);
            return;
        }
        int rc = ble_hs_id_infer_auto(0, &own_type);
        if (!rc) rc = ble_gap_disc(own_type, SCAN_DURATION_MS, &params, scan_event, (void *)epoch);
        if (rc) scan_finish(rc);
    } else if (esp_timer_get_time() >= deadline) {
        if (!ble_gap_disc_active() || !ble_gap_disc_cancel()) {
            scan_finish(-ETIMEDOUT);
        } else if (++scan.cancel_errors == 3) {
            ble_hs_sched_reset(BLE_HS_ECONTROLLER);
        }
    }
}

static int start_scan(void)
{
    const int rc = ble_console_radio_acquire();
    if (rc) return rc;
    if (!scan_initialized) {
        ble_npl_event_init(&scan_work, run_scan, NULL);
        scan_initialized = true;
    }
    portENTER_CRITICAL(&scan_lock);
    if (!++scan.epoch) ++scan.epoch;
    scan.running = true;
    scan.started = scan.valid = scan.truncated = false;
    scan.count = scan.cancel_errors = 0;
    scan.deadline = esp_timer_get_time() + SCAN_WATCHDOG_US;
    portEXIT_CRITICAL(&scan_lock);
    ble_npl_eventq_put(nimble_port_get_dflt_eventq(), &scan_work);
    return 0;
}

static int report_scan(board_console_t *console)
{
    struct scan_entry entries[SCAN_CAPACITY];
    portENTER_CRITICAL(&scan_lock);
    const bool running = scan.running, valid = scan.valid, truncated = scan.truncated;
    const int result = scan.result;
    const unsigned count = scan.count;
    memcpy(entries, scan.entries, count * sizeof(entries[0]));
    portEXIT_CRITICAL(&scan_lock);
    if (running) return reply(console, "BLE scan in progress", 0);
    if (!valid) return reply(console, "No scan results; run ble scan", -ENOENT);
    char line[72];
    if (result) {
        if (result == -ETIMEDOUT) return reply(console, "BLE scan timed out", -ETIMEDOUT);
        (void)snprintf(line, sizeof(line), "BLE scan failed (%d)", result);
        return reply(console, line, -EIO);
    }
    (void)snprintf(line, sizeof(line), "BLE scan: %u address(es)%s", count, truncated ? " (list full)" : "");
    if (reply(console, line, 0)) return -EIO;
    for (unsigned i = 0; i < count; ++i) {
        const uint8_t *a = entries[i].address.val;
        (void)snprintf(line, sizeof(line), "%02X:%02X:%02X:%02X:%02X:%02X %s %d dBm",
            a[5], a[4], a[3], a[2], a[1], a[0], entries[i].address.type == BLE_ADDR_RANDOM ? "random" : "public",
            entries[i].rssi);
        if (reply(console, line, 0)) return -EIO;
    }
    return 0;
}

static void retry_or_stop(int64_t now)
{
    if (!control.retry) control.enabled = false;
    control.next_attempt = now + control.backoff;
    control.backoff = control.backoff < RETRY_MAX_US / 2 ? control.backoff * 2 : RETRY_MAX_US;
}

void board_gatt_control_poll(void)
{
    const int64_t now = esp_timer_get_time();
    portENTER_CRITICAL(&scan_lock);
    const bool scan_timeout = scan.running && now >= scan.deadline;
    portEXIT_CRITICAL(&scan_lock);
    if (scan_timeout) ble_npl_eventq_put(nimble_port_get_dflt_eventq(), &scan_work);

    const uint32_t binding = tail_services_raw_generation();
    const bool active = gatt_tunnel_active();
    if (!active) control.stopping = false;
    if (control.starting && active) {
        if (!control.stopping && (!control.enabled || binding != control.binding)) {
            gatt_tunnel_stop();
            control.stopping = true;
        }
        if (!control.stopping && !control.was_ready && gatt_tunnel_ready_for(binding)) {
            control.was_ready = true;
            control.backoff = RETRY_INITIAL_US;
        }
        return;
    }
    if (control.stopping) return;
    if (control.starting) {
        control.starting = control.stopping = control.was_ready = false;
        if (control.enabled) retry_or_stop(now);
    }
    if (!control.enabled || !binding || now < control.next_attempt || scan_running()) return;
    const int rc = gatt_tunnel_start(&control.config, binding);
    if (!rc) {
        control.starting = true;
        control.binding = binding;
    } else if (rc == -EBUSY || rc == -EAGAIN) {
        control.next_attempt = now + RETRY_INITIAL_US; /* Another BLE role owns the radio. */
    } else {
        retry_or_stop(now);
    }
}

static bool field_copy(char *dst, size_t max, const char *src)
{
    const size_t len = strlen(src);
    if (len >= max) return false;
    memcpy(dst, src, len + 1);
    return true;
}

static uint16_t parse_port(const char *text)
{
    uint32_t port = 0;
    while (*text) {
        const char c = *text++;
        if (c < '0' || c > '9') return 0;
        port = port * 10U + (unsigned)(c - '0');
        if (port > UINT16_MAX) return 0;
    }
    return port;
}

static int configure(board_console_t *console, size_t argc, char *const argv[])
{
    if (control.enabled || gatt_tunnel_active()) return reply(console, "Run ble stop before changing configuration", -EBUSY);
    gatt_tunnel_config_t cfg = {.service = "ffe0", .tx = "ffe1", .rx = "ffe2", .port = GATT_TUNNEL_DEFAULT_PORT};
    if ((argc != 3 && argc != 7) || !field_copy(cfg.address, sizeof(cfg.address), argv[1]) ||
        (strcmp(argv[2], "random") && strcmp(argv[2], "public"))) {
        return reply(console, "Usage: ble config MAC public|random [SERVICE TX RX PORT]", -EINVAL);
    }
    cfg.random_address = !strcmp(argv[2], "random");
    if (argc == 7) {
        if (!field_copy(cfg.service, sizeof(cfg.service), argv[3]) || !field_copy(cfg.tx, sizeof(cfg.tx), argv[4]) ||
            !field_copy(cfg.rx, sizeof(cfg.rx), argv[5])) return reply(console, "Invalid GATT UUID", -EINVAL);
        cfg.port = parse_port(argv[6]);
    }
    if (!gatt_tunnel_validate(&cfg)) return reply(console, "Invalid BLE address, UUID, or TCP port", -EINVAL);
    const int result = save_profile(console, &cfg, control.retry, "Could not save BLE profile");
    if (result) return result;
    control.config = cfg;
    control.saved = true;
    return reply(console, "BLE profile saved; run ble start to arm", 0);
}

static int status(board_console_t *console)
{
    if (!control.saved) return reply(console, "No BLE profile saved; run ble config", 0);
    const uint32_t binding = tail_services_raw_generation();
    const char *state = control.stopping ? "stopping" : !control.enabled ? "stopped" : !binding ? "waiting for Tailnet" :
                        gatt_tunnel_ready_for(binding) ?
                            (tail_services_raw_listening() == control.config.port ? "listening" : "GATT ready; TCP not bound") :
                        control.starting ? "connecting/pairing" :
                        control.next_attempt > esp_timer_get_time() ? "retry/radio wait" : "armed";
    const gatt_tunnel_config_t *cfg = &control.config;
    char line[224];
    (void)snprintf(line, sizeof(line), "BLE %s; retry %s; %s %s; service %s TX %s RX %s; TCP %u", state,
        control.retry ? "on" : "off", cfg->address, cfg->random_address ? "random" : "public", cfg->service,
        cfg->tx, cfg->rx, (unsigned)cfg->port);
    return reply(console, line, 0);
}

int board_gatt_control_command(board_console_t *console, size_t argc, char *const argv[])
{
    if (!(console->flags & BOARD_CONSOLE_PHYSICAL_USB)) return -EPERM;
    if (!argc || (argc == 1 && !strcmp(argv[0], "help"))) return reply(console,
        "ble config MAC public|random [SERVICE TX RX PORT]\r\n"
        "ble retry on|off\r\nble start\r\nble stop\r\nble reconnect\r\nble status\r\nble scan\r\nble scan-results", 0);
    if (!strcmp(argv[0], "config")) return configure(console, argc, argv);
    if (argc == 2 && !strcmp(argv[0], "retry") && (!strcmp(argv[1], "on") || !strcmp(argv[1], "off"))) {
        if (!control.saved) return reply(console, "Run ble config first", -ENOENT);
        if (control.enabled || gatt_tunnel_active()) return reply(console, "Run ble stop before changing retry", -EBUSY);
        const bool retry = !strcmp(argv[1], "on");
        const int result = save_profile(console, &control.config, retry, "Could not save retry policy");
        if (result) return result;
        control.retry = retry;
        return reply(console, retry ? "Retry on; every BLE epoch still needs fresh pairing" : "Retry off", 0);
    }
    if (argc != 1) return reply(console, "Invalid BLE command; type ble help", -EINVAL);
    if (!strcmp(argv[0], "status")) return status(console);
    if (!strcmp(argv[0], "scan-results")) return report_scan(console);
    if (!strcmp(argv[0], "scan")) {
        if (control.enabled) return reply(console, "Run ble stop before scanning", -EBUSY);
        const int rc = start_scan();
        return reply(console, rc ? "BLE scanner unavailable or radio busy" : "BLE scan queued; use ble scan-results", rc);
    }
    if (!strcmp(argv[0], "stop")) {
        control.enabled = false;
        gatt_tunnel_stop();
        control.stopping = gatt_tunnel_active();
        return reply(console, "BLE tunnel stopped; retry disarmed", 0);
    }
    const bool reconnect = !strcmp(argv[0], "reconnect");
    if (reconnect || !strcmp(argv[0], "start")) {
        if (!control.saved) return reply(console, "Run ble config first", -ENOENT);
        if (!reconnect && control.enabled) return reply(console, "BLE tunnel already armed", -EBUSY);
        if (reconnect && gatt_tunnel_active()) {
            gatt_tunnel_stop();
            control.stopping = true;
        }
        control.starting = false; /* Explicit reconnect supersedes any completion/backoff. */
        control.enabled = true;
        control.was_ready = false;
        control.backoff = RETRY_INITIAL_US;
        control.next_attempt = 0;
        return reply(console, "BLE tunnel armed; waiting for Tailnet and fresh pairing", 0);
    }
    return reply(console, "Invalid BLE command; type ble help", -EINVAL);
}
