/* SPDX-License-Identifier: Apache-2.0 */
#include "board_console.h"
#include "dx32_fake_sdk.h"
#include "gatt_tunnel.h"
#include "gatt_tunnel_control.h"
#include "nvs.h"
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

static int64_t now;
static uint32_t binding, used_binding;
static unsigned starts, stops, arms, commits, cancellations;
static bool managed, ready, leased, scanning, fail_open, fail_commit;
static esp_err_t set_error;
static uint8_t committed[160], staged[160];
static size_t committed_len, staged_len;
static gatt_tunnel_config_t used_config;
static char output[8192];
static size_t output_len;
static struct ble_npl_event *queued;
static struct ble_npl_eventq queue;
static ble_gap_event_fn *scan_callback;
static void *scan_arg;

int64_t esp_timer_get_time(void) { return now; }
uint32_t tail_services_raw_generation(void) { return binding; }
uint16_t tail_services_raw_listening(void) { return 0; }

bool gatt_tunnel_validate(const gatt_tunnel_config_t *cfg)
{
    /* The real UUID/address validator is tested by dx32_contract.c. */
    return cfg->port && cfg->port != 23 && cfg->port != 80 &&
           memchr(cfg->address, 0, sizeof(cfg->address)) && strlen(cfg->address) == 17 &&
           memchr(cfg->service, 0, sizeof(cfg->service)) && memchr(cfg->tx, 0, sizeof(cfg->tx)) &&
           memchr(cfg->rx, 0, sizeof(cfg->rx));
}
int gatt_tunnel_start(const gatt_tunnel_config_t *cfg, uint32_t generation)
{
    assert(binding && generation == binding && gatt_tunnel_validate(cfg));
    if (leased || managed) return -EBUSY;
    used_config = *cfg;
    used_binding = generation;
    managed = true;
    ++starts;
    return 0;
}
bool gatt_tunnel_ready_for(uint32_t generation) { return managed && ready && generation == used_binding; }
bool gatt_tunnel_active(void) { return managed; }
void gatt_tunnel_stop(void) { if (managed) { ++stops; ready = false; } }
int ble_console_radio_acquire(void)
{
    if (leased || managed) return -EBUSY;
    leased = true;
    return 0;
}
void ble_console_radio_release(void) { assert(leased && !scanning); leased = false; }
int ble_hs_id_infer_auto(int privacy, uint8_t *addr) { assert(leased && !privacy); *addr = 1; return 0; }
void ble_hs_sched_reset(int reason) { (void)reason; assert(0); }
void ble_npl_event_init(struct ble_npl_event *event, void (*cb)(struct ble_npl_event *), void *arg)
{ assert(!arg); event->cb = cb; }
struct ble_npl_eventq *nimble_port_get_dflt_eventq(void) { return &queue; }
void ble_npl_eventq_put(struct ble_npl_eventq *q, struct ble_npl_event *event)
{ assert(q == &queue); queued = event; }
int ble_gap_disc(uint8_t own, int32_t ms, const struct ble_gap_disc_params *params,
                 ble_gap_event_fn *callback, void *arg)
{
    assert(leased && !scanning && own == 1 && ms == 4000 && params->passive && params->filter_duplicates);
    scan_callback = callback;
    scan_arg = arg;
    scanning = true;
    return 0;
}
int ble_gap_disc_active(void) { return scanning; }
int ble_gap_disc_cancel(void) { assert(scanning); scanning = false; ++cancellations; return 0; }
static void drain(void)
{
    if (queued) {
        struct ble_npl_event *event = queued;
        queued = NULL;
        event->cb(event);
    }
}

esp_err_t nvs_open(const char *name, int mode, nvs_handle_t *out)
{
    assert(!strcmp(name, "gatt_tunnel"));
    if (fail_open) return ESP_ERR_NVS_NOT_INITIALIZED;
    *out = mode;
    return ESP_OK;
}
esp_err_t nvs_get_blob(nvs_handle_t handle, const char *key, void *out, size_t *size)
{
    assert(handle == NVS_READONLY && !strcmp(key, "profile_v1"));
    if (!committed_len || *size < committed_len) return 1;
    *size = committed_len;
    memcpy(out, committed, committed_len);
    return 0;
}
esp_err_t nvs_set_blob(nvs_handle_t handle, const char *key, const void *data, size_t size)
{
    assert(handle == NVS_READWRITE && !strcmp(key, "profile_v1") && size <= sizeof(staged));
    if (set_error == ESP_ERR_NVS_REMOVE_FAILED) {
        /* The new blob survives close and is visible after NVS reinitialization. */
        memcpy(committed, data, size);
        committed_len = size;
    }
    if (set_error != ESP_OK) return set_error;
    staged_len = size;
    memcpy(staged, data, size);
    return 0;
}
esp_err_t nvs_commit(nvs_handle_t handle)
{
    assert(handle == NVS_READWRITE && staged_len);
    if (fail_commit) return ESP_ERR_NVS_INVALID_HANDLE;
    committed_len = staged_len;
    memcpy(committed, staged, staged_len);
    ++commits;
    return 0;
}
void nvs_close(nvs_handle_t handle) { (void)handle; staged_len = 0; }

static bool writer(void *ctx, const uint8_t *data, size_t size)
{
    (void)ctx;
    assert(size < sizeof(output) - output_len);
    memcpy(output + output_len, data, size);
    output_len += size;
    output[output_len] = 0;
    return true;
}

static int legacy_arm(void *ctx, board_console_t *console)
{ (void)ctx; (void)console; ++arms; return 0; }
static const board_console_hooks_t hooks = {.gatt_command = board_gatt_control_command, .ble_arm_result = legacy_arm};

static void command(board_console_t *console, const char *line, const char *expect)
{
    output_len = 0;
    assert(board_console_feed(console, (const uint8_t *)line, strlen(line)));
    if (!strstr(output, expect)) fprintf(stderr, "Expected: %s\nOutput: %s\n", expect, output);
    assert(strstr(output, expect));
}

int main(void)
{
    static const char uncertain_save[] = "BLE save uncertain; running settings unchanged. "
        "After reboot, run ble status before arming; new settings may have loaded\r\n";
    static const char initial_status[] = "BLE stopped; retry on; C1:20:00:00:00:01 random; "
        "service 12345678-90ab-cdef-fedc-ba0987654321 TX ffa1 RX ffa2; TCP 44324\r\n";
    board_console_t usb, remote;
    board_console_init(&usb, writer, NULL, BOARD_CONSOLE_PHYSICAL_USB, NULL, &hooks, NULL);
    board_console_init(&remote, writer, NULL, BOARD_CONSOLE_AUTHORIZED_TAILNET, NULL, &hooks, NULL);
    board_gatt_control_init();
    command(&remote, "ble start\r", "requires physical USB");
    command(&usb, "ble sta\t", "start"); /* Tab lists both start and status. */
    command(&usb, "\x15" "ble status\r", "No BLE profile");
    command(&usb, "board ble\r", BOARD_CONSOLE_PROMPT);
    assert(arms == 1);
    command(&usb, "ble config 06:05:04:03:02:01 public ffe0 ffe1 ffe2 65536\r", "Invalid BLE");
    assert(commits == 0);
    command(&usb, "ble config C1:20:00:00:00:01 random 12345678-90ab-cdef-fedc-ba0987654321 ffa1 ffa2 44324\r",
            "BLE profile saved");
    command(&usb, "ble retry on\r", "needs fresh pairing");
    assert(commits == 2 && committed_len);
    fail_open = true;
    command(&usb, "ble config 06:05:04:03:02:01 public\r", "Could not save BLE profile\r\n");
    fail_open = false;
    set_error = ESP_ERR_NVS_NOT_ENOUGH_SPACE;
    command(&usb, "ble retry off\r", "Could not save retry policy\r\n");
    set_error = ESP_OK;
    fail_commit = true;
    command(&usb, "ble config 06:05:04:03:02:01 public\r", uncertain_save);
    command(&usb, "ble retry off\r", uncertain_save);
    fail_commit = false;
    command(&usb, "ble status\r", initial_status);
    binding = 3;
    board_gatt_control_init();
    board_gatt_control_poll();
    assert(!starts);
    command(&usb, "ble status\r", "BLE stopped; retry on");
    binding = 0;
    command(&usb, "ble start\r", "waiting for Tailnet");
    board_gatt_control_poll();
    assert(!starts);
    binding = 4;
    board_gatt_control_poll();
    assert(starts == 1 && used_binding == 4 && used_config.port == 44324 && used_config.random_address);
    assert(!strcmp(used_config.service, "12345678-90ab-cdef-fedc-ba0987654321"));
    managed = false; /* Setup failure. */
    board_gatt_control_poll();
    now += 999999;
    board_gatt_control_poll();
    assert(starts == 1);
    ++now;
    board_gatt_control_poll();
    assert(starts == 2);
    managed = false; /* Consecutive setup failure backs off longer. */
    board_gatt_control_poll();
    now += 1999999;
    board_gatt_control_poll();
    assert(starts == 2);
    ++now;
    board_gatt_control_poll();
    assert(starts == 3);
    ready = true;
    board_gatt_control_poll();
    binding = 0;
    board_gatt_control_poll();
    assert(stops == 1);
    managed = false;
    board_gatt_control_poll();
    now += 1000000;
    board_gatt_control_poll();
    assert(starts == 3);
    binding = 7;
    board_gatt_control_poll();
    assert(starts == 4 && used_binding == 7);
    ready = true;
    board_gatt_control_poll();
    managed = ready = false; /* Accepted TCP disconnected; relay revoked its BLE route. */
    board_gatt_control_poll();
    now += 1000000;
    board_gatt_control_poll();
    assert(starts == 5 && used_binding == 7);
    command(&usb, "ble reconnect\r", "BLE tunnel armed");
    assert(stops == 2);
    board_gatt_control_poll();
    assert(starts == 5);
    managed = false;
    board_gatt_control_poll();
    assert(starts == 6);
    command(&usb, "ble stop\r", "retry disarmed");
    assert(stops == 3);
    managed = false;
    now += 60000000;
    board_gatt_control_poll();
    assert(starts == 6);
    command(&usb, "ble scan\r", "scan queued");
    drain();
    assert(leased && scanning);
    struct ble_gap_event found = {.type = BLE_GAP_EVENT_DISC, .disc = {{BLE_ADDR_RANDOM, {1, 0, 0, 0, 0x20, 0xc1}}, -55}};
    scan_callback(&found, scan_arg);
    scan_callback(&found, scan_arg); /* deduplicate by address/type */
    struct ble_gap_event done = {.type = BLE_GAP_EVENT_DISC_COMPLETE};
    scanning = false;
    scan_callback(&done, scan_arg);
    command(&usb, "ble scan-results\r", "1 address(es)");
    assert(strstr(output, "C1:20:00:00:00:01 random -55 dBm"));
    void *old_scan = scan_arg;
    command(&usb, "ble scan\r", "scan queued");
    drain();
    scan_callback(&done, old_scan);
    assert(leased && scanning);
    now += 6000000;
    board_gatt_control_poll();
    drain();
    command(&usb, "ble scan-results\r", "scan timed out");
    assert(cancellations == 1 && !leased);
    command(&usb, "ble scan\r", "scan queued");
    drain();
    now += 6000000;
    scanning = false;
    scan_callback(&done, scan_arg); /* SDK completes after the watchdog, before the USB poll. */
    command(&usb, "ble scan-results\r", "scan timed out");
    assert(cancellations == 1 && !leased);

    set_error = ESP_ERR_NVS_REMOVE_FAILED;
    command(&usb, "ble config 06:05:04:03:02:01 public\r", uncertain_save);
    set_error = ESP_OK;
    command(&usb, "ble status\r", initial_status);
    board_gatt_control_poll();
    assert(starts == 6);
    board_gatt_control_init();
    board_gatt_control_poll();
    assert(starts == 6);
    command(&usb, "ble status\r", "BLE stopped; retry on; 06:05:04:03:02:01 public; "
            "service ffe0 TX ffe1 RX ffe2; TCP 2324\r\n");

    committed[committed_len - 1] |= 0x80; /* Corrupt persisted flags must fail closed on boot. */
    board_gatt_control_init();
    command(&usb, "ble status\r", "No BLE profile");
    puts("USB GATT controls, NVS, scan and retry/revocation contracts passed");
    return 0;
}
