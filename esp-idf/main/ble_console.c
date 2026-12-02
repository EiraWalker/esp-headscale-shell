/* SPDX-License-Identifier: Apache-2.0 */
#include "ble_console.h"
#include "board_context.h"

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "host/ble_hs.h"
#include "host/ble_sm.h"
#include "host/ble_store.h"
#include "host/util/util.h"
#include "nimble/nimble_port.h"
#include "nimble/nimble_port_freertos.h"
#include "services/gap/ble_svc_gap.h"
#include "services/gatt/ble_svc_gatt.h"

#if CONFIG_BT_NIMBLE_NVS_PERSIST || CONFIG_BT_NIMBLE_SM_LEGACY || CONFIG_BT_NIMBLE_SM_SC_DEBUG_KEYS
#error "The BLE console requires non-persistent, non-debug Secure Connections only"
#endif
_Static_assert(CONFIG_BT_NIMBLE_MAX_CONNECTIONS == 1, "The BLE console owns one link");

#define PAIR_MS 60000U
#define TX_MS 2000U
#define CLOSE_RETRY_MS 200U
#define CHUNK 20U
#define RX_CAP 512U
#define PASSKEY_COUNT 1000000U
#define CCC_IMPROPERLY_CONFIGURED 0xfd
#define DEVICE_NAME "Zephyr Shell"
#define SHELL_UUID(member) BLE_UUID128_INIT(0xe9, 0x18, 0x2a, 0x45, 0x98, 0x14, \
    0x5c, 0xb5, 0xa9, 0x43, 0x68, 0x9a, (member), 0x00, 0x7a, 0xf4)

static const ble_uuid128_t service_uuid = SHELL_UUID(1);
static const ble_uuid128_t rx_uuid = SHELL_UUID(2);
static const ble_uuid128_t tx_uuid = SHELL_UUID(3);
static const ble_uuid128_t start_uuid = SHELL_UUID(4);
static const ble_uuid16_t ccc_uuid = BLE_UUID16_INIT(0x2902);
static uint16_t tx_handle, ccc_handle;

/* The NimBLE host task owns all phase/link/ATT transitions and calls. The
 * editor task owns its shell and can wait for a confirmation without blocking
 * NimBLE. USB submits an arm request; shared mailbox data uses one short lock. */
enum phase { IDLE, ADVERTISING, PAIRING, STREAMING, CLOSING };
static portMUX_TYPE lock = portMUX_INITIALIZER_UNLOCKED;
static TaskHandle_t editor_task;
static struct ble_npl_event host_work;
static struct ble_npl_callout window_timer, tx_timer, close_timer;
static struct {
    uint16_t conn;
    uint8_t addr_type;
    uintptr_t generation;
    int64_t deadline, tx_deadline;
    bool passkey_sent, paired, subscribed, terminating, tx_inflight;
} host = {.conn = BLE_HS_CONN_HANDLE_NONE};

static struct {
    enum phase phase;
    bool ready, arm_requested, editor_attached, central_lease;
    bool announce_ready;
    int announce_error;
    uint8_t address[6];
    uint32_t passkey_plus_one;  /* zero means no pending USB notice */
    uint8_t rx[RX_CAP], tx[CHUNK];
    size_t rx_head, rx_len, tx_len;
} io;

/* In ESP-IDF these are supplied by the RAM/NVS store implementation; the
 * NVS store is deliberately compiled out for this application. */
void ble_store_config_init(void);

static int gap_event(struct ble_gap_event *event, void *arg);

static void schedule_host(void)
{
    ble_npl_eventq_put(nimble_port_get_dflt_eventq(), &host_work);
}

static void wake_editor(void)
{
    xTaskNotifyGive(editor_task);
}

static void set_phase(enum phase phase)
{
    portENTER_CRITICAL(&lock);
    io.phase = phase;
    portEXIT_CRITICAL(&lock);
}

static bool within_window(void)
{
    return esp_timer_get_time() < host.deadline;
}

static bool pairing(uint16_t conn)
{
    return conn == host.conn && io.phase == PAIRING && within_window();
}

static bool authorized(uint16_t conn)
{
    return conn == host.conn && host.paired && (pairing(conn) || io.phase == STREAMING);
}

static void invalidate_stream(void)
{
    portENTER_CRITICAL(&lock);
    io.phase = CLOSING;
    io.rx_head = io.rx_len = io.tx_len = 0;
    memset(io.rx, 0, sizeof(io.rx));
    memset(io.tx, 0, sizeof(io.tx));
    io.announce_ready = false;
    io.passkey_plus_one = 0;
    portEXIT_CRITICAL(&lock);
    wake_editor();
}

static void close_link(void)
{
    invalidate_stream();
    /* Defer controller work until the current GAP/ATT callback has returned. */
    schedule_host();
}

static int write_data(uint16_t conn, uint16_t attr, struct ble_gatt_access_ctxt *ctx, void *arg)
{
    (void)attr;
    if (ctx->op != BLE_GATT_ACCESS_OP_WRITE_CHR) {
        return BLE_ATT_ERR_READ_NOT_PERMITTED;
    }
    if (ctx->offset != 0) {
        return BLE_ATT_ERR_INVALID_OFFSET;
    }
    bool start = arg != NULL;
    size_t len = OS_MBUF_PKTLEN(ctx->om);
    uint8_t data[CHUNK];
    if (len == 0 || len > CHUNK || (start && len != 1) ||
        os_mbuf_copydata(ctx->om, 0, len, data)) {
        return BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN;
    }
    if (!authorized(conn)) {
        return BLE_ATT_ERR_INSUFFICIENT_AUTHOR;
    }
    if (start) {
        if (data[0] != 1) {
            return BLE_ATT_ERR_VALUE_NOT_ALLOWED;
        }
        if (!pairing(conn)) {
            return BLE_ATT_ERR_INSUFFICIENT_AUTHOR;
        }
        if (!host.subscribed) {
            return CCC_IMPROPERLY_CONFIGURED;
        }
        ble_npl_callout_stop(&window_timer);
        set_phase(STREAMING);
        wake_editor();
        return 0;
    }
    if (io.phase != STREAMING || !host.subscribed) {
        return BLE_ATT_ERR_INSUFFICIENT_AUTHOR;
    }

    portENTER_CRITICAL(&lock);
    bool full = len > RX_CAP - io.rx_len;
    if (!full) {
        for (size_t i = 0; i < len; ++i) {
            io.rx[(io.rx_head + io.rx_len + i) % RX_CAP] = data[i];
        }
        io.rx_len += len;
    }
    portEXIT_CRITICAL(&lock);
    if (full) {
        close_link();
        return BLE_ATT_ERR_INSUFFICIENT_RES;
    }
    wake_editor();
    return 0;
}

static int tx_no_read(uint16_t conn, uint16_t attr, struct ble_gatt_access_ctxt *ctx, void *arg)
{
    (void)conn;
    (void)attr;
    (void)ctx;
    (void)arg;
    return BLE_ATT_ERR_READ_NOT_PERMITTED;
}

static char start_tag;
static const struct ble_gatt_chr_def characteristics[] = {
    {.uuid = &rx_uuid.u, .access_cb = write_data, .min_key_size = 16,
     .flags = BLE_GATT_CHR_F_WRITE | BLE_GATT_CHR_F_WRITE_ENC | BLE_GATT_CHR_F_WRITE_AUTHEN},
    /* NimBLE owns the CCCD. Its security flags control writes; the stack
     * permits a pre-auth read of the zero/default configuration. */
    {.uuid = &tx_uuid.u, .access_cb = tx_no_read, .val_handle = &tx_handle,
     .flags = BLE_GATT_CHR_F_INDICATE | BLE_GATT_CHR_F_NOTIFY_INDICATE_ENC |
              BLE_GATT_CHR_F_NOTIFY_INDICATE_AUTHEN | BLE_GATT_CHR_F_NOTIFY_INDICATE_AUTHOR},
    {.uuid = &start_uuid.u, .access_cb = write_data, .min_key_size = 16, .arg = &start_tag,
     .flags = BLE_GATT_CHR_F_WRITE | BLE_GATT_CHR_F_WRITE_ENC | BLE_GATT_CHR_F_WRITE_AUTHEN},
    {0},
};
static const struct ble_gatt_svc_def services[] = {
    {.type = BLE_GATT_SVC_TYPE_PRIMARY, .uuid = &service_uuid.u, .characteristics = characteristics},
    {0},
};

static bool secure_conn(uint16_t conn)
{
    struct ble_gap_conn_desc desc;
    return ble_gap_conn_find(conn, &desc) == 0 && desc.sec_state.encrypted &&
           desc.sec_state.authenticated && desc.sec_state.bonded && desc.sec_state.key_size == 16;
}

static int gap_event(struct ble_gap_event *event, void *arg)
{
    if ((uintptr_t)arg != host.generation) {
        if (event->type == BLE_GAP_EVENT_CONNECT && !event->connect.status) {
            (void)ble_gap_terminate(event->connect.conn_handle, BLE_ERR_REM_USER_CONN_TERM);
        }
        return event->type == BLE_GAP_EVENT_REPEAT_PAIRING ? BLE_GAP_REPEAT_PAIRING_IGNORE : 0;
    }
    switch (event->type) {
    case BLE_GAP_EVENT_CONNECT:
        if (!event->connect.status) {
            host.conn = event->connect.conn_handle;
        }
        if (event->connect.status || io.phase != ADVERTISING || !within_window()) {
            close_link();
        } else {
            set_phase(PAIRING);
            int rc = ble_gap_security_initiate(host.conn);
            if (rc && rc != BLE_HS_EALREADY) {
                close_link();
            }
        }
        break;
    case BLE_GAP_EVENT_ADV_COMPLETE:
        if (io.phase == ADVERTISING) {
            close_link();
        }
        break;
    case BLE_GAP_EVENT_DISCONNECT:
        if (event->disconnect.conn.conn_handle == host.conn) {
            host.conn = BLE_HS_CONN_HANDLE_NONE;
            close_link();
        }
        break;
    case BLE_GAP_EVENT_TERM_FAILURE:
        if (event->term_failure.conn_handle == host.conn && io.phase == CLOSING) {
            host.terminating = false;
            schedule_host();
        }
        break;
    case BLE_GAP_EVENT_REPEAT_PAIRING:
        if (event->repeat_pairing.conn_handle == host.conn) {
            close_link();
        }
        return BLE_GAP_REPEAT_PAIRING_IGNORE;
    case BLE_GAP_EVENT_PASSKEY_ACTION:
        if (event->passkey.conn_handle != host.conn) {
            break;
        }
        if (!pairing(host.conn) || host.passkey_sent || event->passkey.params.action != BLE_SM_IOACT_DISP) {
            close_link();
            break;
        }
        uint32_t sample = UINT32_MAX;
        const uint32_t limit = UINT32_MAX - UINT32_MAX % PASSKEY_COUNT;
        for (unsigned attempt = 0; sample >= limit && attempt < 4; ++attempt) {
            sample = esp_random();
        }
        if (sample >= limit) {
            close_link();
            break;
        }
        struct ble_sm_io key = {.action = BLE_SM_IOACT_DISP, .passkey = sample % PASSKEY_COUNT};
        host.passkey_sent = true;
        if (ble_sm_inject_io(host.conn, &key)) {
            close_link();
            break;
        }
        portENTER_CRITICAL(&lock);
        io.passkey_plus_one = key.passkey + 1;
        portEXIT_CRITICAL(&lock);
        wake_editor();
        break;
    case BLE_GAP_EVENT_ENC_CHANGE:
        if (event->enc_change.conn_handle == host.conn) {
            /* Fresh SC passkey exchange plus the encryption event after SMP key
             * distribution. A restored LTK cannot satisfy the passkey gate. */
            if (!event->enc_change.status && pairing(host.conn) && host.passkey_sent &&
                !host.paired && secure_conn(host.conn)) {
                host.paired = true;
            } else {
                close_link();
            }
        }
        break;
    case BLE_GAP_EVENT_AUTHORIZE:
        event->authorize.out_response = BLE_GAP_AUTHORIZE_REJECT;
        if (event->authorize.attr_handle == ccc_handle && !event->authorize.is_read &&
            authorized(event->authorize.conn_handle)) {
            event->authorize.out_response = BLE_GAP_AUTHORIZE_ACCEPT;
        }
        break;
    case BLE_GAP_EVENT_SUBSCRIBE:
        if (event->subscribe.conn_handle == host.conn && event->subscribe.attr_handle == tx_handle) {
            host.subscribed = event->subscribe.reason == BLE_GAP_SUBSCRIBE_REASON_WRITE &&
                event->subscribe.cur_indicate && authorized(host.conn);
            if (!host.subscribed && io.phase == STREAMING) {
                close_link();
            }
        }
        break;
    case BLE_GAP_EVENT_NOTIFY_TX:
        if (event->notify_tx.conn_handle == host.conn && event->notify_tx.attr_handle == tx_handle &&
            event->notify_tx.indication && host.tx_inflight && io.phase == STREAMING) {
            if (event->notify_tx.status == BLE_HS_EDONE && esp_timer_get_time() < host.tx_deadline) {
                host.tx_inflight = false;
                ble_npl_callout_stop(&tx_timer);
                portENTER_CRITICAL(&lock);
                io.tx_len = 0;
                portEXIT_CRITICAL(&lock);
                wake_editor();
            } else if (event->notify_tx.status != 0) {
                close_link();
            }
        }
        break;
    default:
        break;
    }
    return 0;
}

static int start_advertising(void)
{
    int rc = ble_store_clear();
    if (rc) {
        return rc;
    }
    struct ble_hs_adv_fields fields = {
        .flags = BLE_HS_ADV_F_DISC_GEN | BLE_HS_ADV_F_BREDR_UNSUP,
        .uuids128 = &service_uuid, .num_uuids128 = 1, .uuids128_is_complete = 1,
    };
    rc = ble_gap_adv_set_fields(&fields);
    if (!rc) {
        struct ble_hs_adv_fields scan = {
            .name = (const uint8_t *)DEVICE_NAME, .name_len = sizeof(DEVICE_NAME) - 1,
            .name_is_complete = 1,
        };
        rc = ble_gap_adv_rsp_set_fields(&scan);
    }
    if (rc) {
        return rc;
    }
    const struct ble_gap_adv_params params = {
        .conn_mode = BLE_GAP_CONN_MODE_UND, .disc_mode = BLE_GAP_DISC_MODE_GEN,
    };
    host.deadline = esp_timer_get_time() + PAIR_MS * 1000LL;
    set_phase(ADVERTISING);
    /* A tick-based backend can fire up to one tick ahead of the absolute
     * deadline. ATT checks that deadline independently of the callout. */
    if (ble_npl_callout_reset(&window_timer, ble_npl_time_ms_to_ticks32(PAIR_MS) + 1)) {
        return EIO;
    }
    ++host.generation;
    return ble_gap_adv_start(host.addr_type, NULL, PAIR_MS, &params, gap_event, (void *)host.generation);
}

static void process_close(void)
{
    ble_npl_callout_stop(&window_timer);
    ble_npl_callout_stop(&tx_timer);
    if (ble_gap_adv_active()) {
        int rc = ble_gap_adv_stop();
        if (rc && rc != BLE_HS_EALREADY) {
            goto retry;
        }
    }
    if (host.conn != BLE_HS_CONN_HANDLE_NONE) {
        if (!host.terminating) {
            int rc = ble_gap_terminate(host.conn, BLE_ERR_REM_USER_CONN_TERM);
            if (rc && rc != BLE_HS_EALREADY) {
                goto retry;
            }
            host.terminating = true;
        }
        return;  /* The disconnect callback follows SMP/ATT teardown. */
    }
    if (ble_store_clear()) {
        goto retry;  /* Fail closed rather than rearm with an old bond. */
    }
    host.terminating = host.passkey_sent = host.paired = host.subscribed = host.tx_inflight = false;
    set_phase(IDLE);
    return;

retry:
    (void)ble_npl_callout_reset(&close_timer, ble_npl_time_ms_to_ticks32(CLOSE_RETRY_MS));
}

static void run_host(struct ble_npl_event *event)
{
    (void)event;
    portENTER_CRITICAL(&lock);
    bool ready = io.ready;
    bool arm = io.arm_requested;
    if (arm) {
        /* Keep subsequent USB arm requests out until this request finishes. */
        io.phase = ADVERTISING;
        io.arm_requested = false;
    }
    portEXIT_CRITICAL(&lock);
    if (!ready) {
        return;
    }
    if (arm) {
        int rc = start_advertising();
        portENTER_CRITICAL(&lock);
        io.announce_ready = rc == 0;
        io.announce_error = rc;
        portEXIT_CRITICAL(&lock);
        wake_editor();
        if (rc) {
            close_link();
        }
    }
    if ((io.phase == ADVERTISING || io.phase == PAIRING) && !within_window()) {
        invalidate_stream();
    }
    if (io.phase == CLOSING) {
        process_close();
    }
    if (io.phase != STREAMING) {
        return;
    }
    if (host.tx_inflight) {
        if (esp_timer_get_time() >= host.tx_deadline) {
            close_link();
        }
        return;
    }
    uint8_t data[CHUNK];
    portENTER_CRITICAL(&lock);
    size_t len = io.tx_len;
    memcpy(data, io.tx, len);
    portEXIT_CRITICAL(&lock);
    if (!len) {
        return;
    }
    host.tx_deadline = esp_timer_get_time() + TX_MS * 1000LL;
    host.tx_inflight = true;
    if (ble_npl_callout_reset(&tx_timer, ble_npl_time_ms_to_ticks32(TX_MS) + 1)) {
        close_link();
        return;
    }
    struct os_mbuf *om = ble_hs_mbuf_from_flat(data, len);
    /* NimBLE takes mbuf ownership on both success and failure. */
    if (!om || ble_gatts_indicate_custom(host.conn, tx_handle, om)) {
        close_link();
    }
}

static bool stream_active(void)
{
    portENTER_CRITICAL(&lock);
    bool active = io.phase == STREAMING;
    portEXIT_CRITICAL(&lock);
    return active;
}

struct editor_output {
    uint8_t bytes[CHUNK];
    size_t len;
};

static bool flush_output(struct editor_output *out)
{
    if (!out->len) {
        return stream_active();
    }
    portENTER_CRITICAL(&lock);
    bool active = io.phase == STREAMING;
    if (active) {
        memcpy(io.tx, out->bytes, out->len);
        io.tx_len = out->len;
    }
    portEXIT_CRITICAL(&lock);
    out->len = 0;
    if (active) {
        schedule_host();
    }
    while (active) {
        portENTER_CRITICAL(&lock);
        active = io.phase == STREAMING;
        bool pending = io.tx_len != 0;
        portEXIT_CRITICAL(&lock);
        if (!pending || !active) {
            return active;
        }
        ulTaskNotifyTake(pdTRUE, portMAX_DELAY);  /* Host closes the link after TX_MS. */
    }
    return false;
}

static bool editor_write(void *ctx, const uint8_t *bytes, size_t len)
{
    struct editor_output *out = ctx;
    if (!stream_active()) {
        return false;
    }
    while (len--) {
        out->bytes[out->len++] = *bytes++;
        if (out->len == sizeof(out->bytes) && !flush_output(out)) {
            return false;
        }
    }
    return true;
}

static void editor_loop(void *arg)
{
    (void)arg;
    board_console_t editor;
    struct editor_output out = {0};
    bool attached = false;
    for (;;) {
        char notice[112];
        uint8_t address[6], data[CHUNK];
        size_t len = 0;
        portENTER_CRITICAL(&lock);
        bool ready_notice = io.announce_ready;
        int error = io.announce_error;
        uint32_t passkey_plus_one = io.passkey_plus_one;
        io.announce_ready = false;
        io.announce_error = 0;
        io.passkey_plus_one = 0;
        memcpy(address, io.address, sizeof(address));
        bool active = io.phase == STREAMING;
        bool start = active && !attached;
        if (active) {
            io.editor_attached = true;
            len = io.rx_len < CHUNK ? io.rx_len : CHUNK;
            for (size_t i = 0; i < len; i++) {
                data[i] = io.rx[io.rx_head];
                io.rx_head = (io.rx_head + 1) % RX_CAP;
            }
            io.rx_len -= len;
        }
        portEXIT_CRITICAL(&lock);

        if (ready_notice) {
            snprintf(notice, sizeof(notice), "\r\nBLE ready for 60 seconds; select %02X:%02X:%02X:%02X:%02X:%02X (%s) in USB Serial Bridge\r\n",
                     (unsigned)address[5], (unsigned)address[4], (unsigned)address[3],
                     (unsigned)address[2], (unsigned)address[1], (unsigned)address[0], DEVICE_NAME);
            board_usb_notice(notice);
        }
        if (error) {
            snprintf(notice, sizeof(notice), "\r\nBLE arm failed (%d); retry with board ble\r\n", error);
            board_usb_notice(notice);
        }
        if (passkey_plus_one) {
            snprintf(notice, sizeof(notice), "\r\nBLE passkey: %06" PRIu32 "\r\n", passkey_plus_one - 1);
            board_usb_notice(notice);  /* Never send a passkey to logs, TLS, or BLE. */
            memset(notice, 0, sizeof(notice));
        }
        if (start) {
            attached = true;
            board_console_init(&editor, editor_write, &out, 0, &board_shared, &board_hooks, NULL);
            (void)board_console_prompt(&editor);
        }
        if (len && stream_active()) {
            (void)board_console_feed(&editor, data, len);
        }
        if (start || len) {
            (void)flush_output(&out);
            continue;
        }
        if (!active && attached) {
            memset(&editor, 0, sizeof(editor));
            memset(&out, 0, sizeof(out));
            attached = false;
            portENTER_CRITICAL(&lock);
            io.editor_attached = false;
            portEXIT_CRITICAL(&lock);
        }
        ulTaskNotifyTake(pdTRUE, portMAX_DELAY);
    }
}

/* Called with lock held; checking and reserving are one operation. */
static int radio_available(void)
{
    if (!io.ready) {
        return -EAGAIN;
    }
    if (io.phase != IDLE || io.arm_requested || io.editor_attached || io.central_lease) {
        return -EBUSY;
    }
    return 0;
}

bool ble_console_radio_idle(void)
{
    portENTER_CRITICAL(&lock);
    bool idle = radio_available() == 0;
    portEXIT_CRITICAL(&lock);
    return idle;
}

int ble_console_radio_acquire(void)
{
    portENTER_CRITICAL(&lock);
    int rc = radio_available();
    if (!rc) {
        io.central_lease = true;
    }
    portEXIT_CRITICAL(&lock);
    return rc;
}

void ble_console_radio_release(void)
{
    portENTER_CRITICAL(&lock);
    io.central_lease = false;
    portEXIT_CRITICAL(&lock);
}

int ble_console_arm(void)
{
    portENTER_CRITICAL(&lock);
    int rc = radio_available();
    if (!rc) {
        io.arm_requested = true;
    }
    portEXIT_CRITICAL(&lock);
    if (!rc) {
        schedule_host();
    }
    return rc;
}

static void host_reset(int reason)
{
    (void)reason;
    portENTER_CRITICAL(&lock);
    io.ready = io.arm_requested = false;
    portEXIT_CRITICAL(&lock);
    host.conn = BLE_HS_CONN_HANDLE_NONE;
    ++host.generation;
    invalidate_stream();
}

static void host_sync(void)
{
    uint8_t address[6];
    if (ble_hs_util_ensure_addr(0) || ble_hs_id_infer_auto(0, &host.addr_type) ||
        ble_hs_id_copy_addr(host.addr_type, address, NULL) ||
        ble_gatts_find_dsc(&service_uuid.u, &tx_uuid.u, &ccc_uuid.u, &ccc_handle)) {
        return;
    }
    portENTER_CRITICAL(&lock);
    memcpy(io.address, address, sizeof(address));
    io.ready = true;
    portEXIT_CRITICAL(&lock);
    schedule_host();  /* A controller reset may have interrupted bond cleanup. */
}

static void host_loop(void *arg)
{
    (void)arg;
    nimble_port_run();
    nimble_port_freertos_deinit();
}

void ble_console_init(void)
{
    if (nimble_port_init() != 0) {
        return;
    }
    ble_hs_cfg.reset_cb = host_reset;
    ble_hs_cfg.sync_cb = host_sync;
    ble_hs_cfg.sm_io_cap = BLE_SM_IO_CAP_DISP_ONLY;
    ble_hs_cfg.sm_bonding = 1;
    ble_hs_cfg.sm_mitm = 1;
    ble_hs_cfg.sm_sc = 1;
    ble_hs_cfg.sm_sc_only = 1;
    /* The local MITM bit is enough to select passkey with a keyboard peer.
     * Do not require the peer's separate AuthReq MITM bit; the final gate
     * requires a fresh passkey, SC-only, authenticated encryption and 16 bytes. */
    ble_hs_cfg.sm_sec_lvl = 0;
    ble_hs_cfg.sm_our_key_dist = BLE_SM_PAIR_KEY_DIST_ENC;
    ble_hs_cfg.sm_their_key_dist = BLE_SM_PAIR_KEY_DIST_ENC | BLE_SM_PAIR_KEY_DIST_ID;
    ble_svc_gap_init();
    ble_svc_gatt_init();
    ble_store_config_init();
    if (ble_svc_gap_device_name_set(DEVICE_NAME) || ble_gatts_count_cfg(services) ||
        ble_gatts_add_svcs(services)) {
        (void)nimble_port_deinit();
        return;
    }
    struct ble_npl_eventq *queue = nimble_port_get_dflt_eventq();
    struct ble_npl_callout *const timers[] = {&window_timer, &tx_timer, &close_timer};
    size_t initialized = 0;
    ble_npl_event_init(&host_work, run_host, NULL);
    for (; initialized < sizeof(timers) / sizeof(timers[0]); ++initialized) {
        if (ble_npl_callout_init(timers[initialized], queue, run_host, NULL)) {
            goto failed;
        }
    }
    if (xTaskCreate(editor_loop, "ble-editor", 4096, NULL, 4, &editor_task) != pdPASS) {
        goto failed;
    }
    nimble_port_freertos_init(host_loop);
    return;

failed:
    while (initialized) {
        ble_npl_callout_deinit(timers[--initialized]);
    }
    ble_npl_event_deinit(&host_work);
    (void)nimble_port_deinit();
}
