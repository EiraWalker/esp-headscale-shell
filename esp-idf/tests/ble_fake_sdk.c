/* SPDX-License-Identifier: Apache-2.0 */
#include "ble_fake_sdk.h"
#include "board_context.h"

#include <assert.h>
#include <setjmp.h>
#include <string.h>

board_console_shared_t board_shared;
const board_console_hooks_t board_hooks;
struct ble_hs_cfg ble_hs_cfg;
struct ble_gap_conn_desc fake_peer;
const struct ble_gatt_svc_def *fake_services;
uint16_t fake_tx_handle = 8, fake_ccc_handle = 9;
unsigned fake_advertisements, fake_disconnects, fake_passkeys, fake_forgets;
uint32_t fake_injected = UINT32_MAX;
int64_t fake_now;
uint8_t fake_output[256];
size_t fake_output_len;

static bool advertising;
static int (*gap_cb)(struct ble_gap_event *, void *);
static void *gap_arg;
static struct ble_npl_eventq queue;
static struct ble_npl_event *events[16];
static struct ble_npl_callout *timers[4];
static size_t n_events, n_timers;
static void (*editor_task)(void *);
static jmp_buf stop_editor;
static bool ack_output, pending_ack, editor_link;

void fake_pump(void)
{
    unsigned steps = 0;
    for (;;) {
        for (size_t i = 0; i < n_timers; i++) {
            struct ble_npl_callout *timer = timers[i];
            if (timer->due && timer->due <= fake_now) {
                timer->due = 0;
                ble_npl_eventq_put(&queue, &timer->ev);
            }
        }
        if (!n_events) {
            return;
        }
        assert(++steps <= 32);
        struct ble_npl_event *ev = events[0];
        memmove(events, events + 1, --n_events * sizeof(*events));
        ev->queued = false;
        ev->cb(ev);
    }
}

int fake_gap(struct ble_gap_event *event)
{
    assert(gap_cb);
    if (event->type == BLE_GAP_EVENT_CONNECT) {
        advertising = false;
    }
    return gap_cb(event, gap_arg);
}

int64_t esp_timer_get_time(void) { return fake_now; }
uint32_t esp_random(void) { return 6123456; }
int nimble_port_init(void) { return 0; }
int nimble_port_deinit(void) { return 0; }
void nimble_port_run(void) { assert(0); }
void nimble_port_freertos_init(void (*task)(void *)) { assert(task); }
void nimble_port_freertos_deinit(void) { assert(0); }
struct ble_npl_eventq *nimble_port_get_dflt_eventq(void) { return &queue; }
void ble_npl_event_init(struct ble_npl_event *ev, void (*cb)(struct ble_npl_event *), void *arg)
{
    assert(!arg);
    ev->cb = cb;
}
void ble_npl_eventq_put(struct ble_npl_eventq *q, struct ble_npl_event *ev)
{
    assert(q == &queue);
    if (!ev->queued) {
        assert(n_events < sizeof(events) / sizeof(*events));
        ev->queued = true;
        events[n_events++] = ev;
    }
}
void ble_npl_event_deinit(struct ble_npl_event *ev) { assert(ev->cb && !ev->queued); }
int ble_npl_callout_init(struct ble_npl_callout *timer, struct ble_npl_eventq *q,
                         void (*cb)(struct ble_npl_event *), void *arg)
{
    assert(q == &queue && n_timers < sizeof(timers) / sizeof(*timers));
    ble_npl_event_init(&timer->ev, cb, arg);
    timers[n_timers++] = timer;
    return 0;
}
void ble_npl_callout_deinit(struct ble_npl_callout *timer) { ble_npl_event_deinit(&timer->ev); }
int ble_npl_callout_reset(struct ble_npl_callout *timer, uint32_t ms)
{
    timer->due = fake_now + 1000LL * ms;
    return 0;
}
void ble_npl_callout_stop(struct ble_npl_callout *timer) { timer->due = 0; }
uint32_t ble_npl_time_ms_to_ticks32(uint32_t ms) { return ms; }

int xTaskCreate(void (*task)(void *), const char *name, unsigned stack, void *arg, int prio, TaskHandle_t *out)
{
    assert(task && name && stack && !arg && prio);
    editor_task = task;
    *out = &queue;
    return pdPASS;
}
void xTaskNotifyGive(TaskHandle_t task) { assert(task == &queue); }
uint32_t ulTaskNotifyTake(int clear, uint32_t wait)
{
    assert(clear == pdTRUE && wait == portMAX_DELAY);
    fake_pump();
    if (pending_ack) {
        if (ack_output) {
            struct ble_gap_event ack = {.type=BLE_GAP_EVENT_NOTIFY_TX, .notify_tx={
                .conn_handle=4, .attr_handle=fake_tx_handle, .indication=1, .status=BLE_HS_EDONE}};
            fake_gap(&ack);
        } else {
            fake_now += 2001000;
            fake_pump();
        }
        pending_ack = false;
        return 1;
    }
    if (editor_link) {
        struct ble_gap_event disconnect = {.type=BLE_GAP_EVENT_DISCONNECT,
                                          .disconnect.conn.conn_handle=4};
        fake_gap(&disconnect);
        fake_pump();
        editor_link = false;
        return 1;
    }
    longjmp(stop_editor, 1);  /* Stop at the idle boundary after teardown. */
}

void fake_run_editor(bool confirm)
{
    ack_output = confirm;
    editor_link = true;
    fake_output_len = 0;
    if (setjmp(stop_editor) == 0) {
        editor_task(NULL);
        assert(0);
    }
}

void board_usb_notice(const char *msg)
{
    if (strstr(msg, "BLE passkey: ")) {
        assert(strcmp(msg, "\r\nBLE passkey: 123456\r\n") == 0);
        ++fake_passkeys;
    }
}

void ble_svc_gap_init(void) {}
void ble_svc_gatt_init(void) {}
void ble_store_config_init(void) {}
int ble_store_clear(void) { ++fake_forgets; return 0; }
int ble_svc_gap_device_name_set(const char *name) { assert(strcmp(name, "Zephyr Shell") == 0); return 0; }
int ble_gatts_count_cfg(const struct ble_gatt_svc_def *defs) { assert(defs); return 0; }
int ble_gatts_add_svcs(const struct ble_gatt_svc_def *defs)
{
    fake_services = defs;
    *defs[0].characteristics[1].val_handle = fake_tx_handle;
    return 0;
}
int ble_gatts_find_dsc(const ble_uuid_t *svc, const ble_uuid_t *chr, const ble_uuid_t *dsc, uint16_t *out)
{
    assert(svc == fake_services[0].uuid && chr == fake_services[0].characteristics[1].uuid);
    assert(((const ble_uuid16_t *)dsc)->value == 0x2902);
    *out = fake_ccc_handle;
    return 0;
}
int ble_gap_adv_set_fields(const struct ble_hs_adv_fields *fields)
{
    assert(&fields->uuids128->u == fake_services[0].uuid && fields->num_uuids128 == 1);
    return 0;
}
int ble_gap_adv_rsp_set_fields(const struct ble_hs_adv_fields *fields)
{
    assert(fields->name_is_complete && fields->name_len == 12 && memcmp(fields->name, "Zephyr Shell", 12) == 0);
    return 0;
}
int ble_gap_adv_start(uint8_t type, const void *peer, int32_t duration, const struct ble_gap_adv_params *params,
                      int (*cb)(struct ble_gap_event *, void *), void *arg)
{
    assert(type == 0 && !peer && duration == 60000 && params->conn_mode == BLE_GAP_CONN_MODE_UND);
    assert(!advertising && cb);
    gap_cb = cb;
    gap_arg = arg;
    advertising = true;
    ++fake_advertisements;
    return 0;
}
int ble_gap_adv_active(void) { return advertising; }
int ble_gap_adv_stop(void) { advertising = false; return 0; }
int ble_gap_terminate(uint16_t conn, uint8_t reason)
{
    assert(conn == 4 && reason == BLE_ERR_REM_USER_CONN_TERM);
    ++fake_disconnects;
    return 0;
}
int ble_gap_security_initiate(uint16_t conn) { assert(conn == 4); return 0; }
int ble_gap_conn_find(uint16_t conn, struct ble_gap_conn_desc *desc) { assert(conn == 4); *desc = fake_peer; return 0; }
int ble_sm_inject_io(uint16_t conn, struct ble_sm_io *key)
{
    assert(conn == 4 && key->action == BLE_SM_IOACT_DISP);
    fake_injected = key->passkey;
    return 0;
}
int ble_hs_util_ensure_addr(int random) { assert(!random); return 0; }
int ble_hs_id_infer_auto(int privacy, uint8_t *type) { assert(!privacy); *type = 0; return 0; }
int ble_hs_id_copy_addr(uint8_t type, uint8_t *address, int *unused)
{
    assert(!type && !unused);
    memcpy(address, (uint8_t[]){6, 5, 4, 3, 2, 1}, 6);
    return 0;
}
int os_mbuf_copydata(const struct os_mbuf *om, int offset, int len, void *out)
{
    assert(offset >= 0 && len >= 0 && (size_t)(offset + len) <= om->len);
    memcpy(out, om->bytes + offset, len);
    return 0;
}
struct os_mbuf *ble_hs_mbuf_from_flat(const void *bytes, uint16_t len)
{
    static uint8_t payload[20];
    static struct os_mbuf om = { .bytes = payload };
    assert(len && len <= sizeof(payload));
    memcpy(payload, bytes, len);
    om.len = len;
    return &om;
}
int ble_gatts_indicate_custom(uint16_t conn, uint16_t attr, struct os_mbuf *om)
{
    assert(conn == 4 && attr == fake_tx_handle && !pending_ack);
    assert(fake_output_len + om->len <= sizeof(fake_output));
    memcpy(fake_output + fake_output_len, om->bytes, om->len);
    fake_output_len += om->len;
    pending_ack = true;
    /* NimBLE emits status=0 at send time, distinct from peer confirmation. */
    struct ble_gap_event sent = {.type=BLE_GAP_EVENT_NOTIFY_TX, .notify_tx={
        .conn_handle=4, .attr_handle=fake_tx_handle, .indication=1}};
    fake_gap(&sent);
    return 0;
}
