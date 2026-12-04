/* SPDX-License-Identifier: Apache-2.0 */
#include "dx32_bridge.h"
#include "gatt_tunnel.h"
#include "ble_console.h"
#include "tail_services.h"

#include <errno.h>
#include <string.h>

#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "host/ble_hs.h"
#include "host/ble_sm.h"
#include "host/ble_store.h"
#include "nimble/nimble_port.h"

#if !CONFIG_BT_NIMBLE_SM_SC || CONFIG_BT_NIMBLE_SM_LEGACY || CONFIG_BT_NIMBLE_SM_SC_DEBUG_KEYS || CONFIG_BT_NIMBLE_NVS_PERSIST
#error "GATT tunnel requires non-persistent, non-debug Secure Connections only"
#endif
#if CONFIG_BT_NIMBLE_ENABLE_CONN_REATTEMPT || CONFIG_BT_NIMBLE_EATT_CHAN_NUM
#error "GATT tunnel requires no NimBLE connection reattempts and a single fixed ATT bearer"
#endif
_Static_assert(CONFIG_BT_NIMBLE_MAX_CONNECTIONS == 1, "GATT tunnel shares one BLE link");

#define CONNECT_MS 8000U
#define SETUP_MS 60000U
#define CLOSE_RETRY_MS 200U
#define NO_RSP_PACE_US 50000LL
#define MAX_IO_MS 5000U
#define DEFAULT_ATT_PAYLOAD 20U
#define MAX_ATT_PAYLOAD 512U
#define LEGACY_RX_CAP 512U
#define RX_CAP 2048U
#define PASSKEY_COUNT 1000000U

static const uint8_t bluetooth_base[16] = {0xfb, 0x34, 0x9b, 0x5f, 0x80, 0x00, 0x00, 0x80,
                                           0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};

struct gatt_profile {
    ble_uuid_any_t service, tx, rx;
    uint16_t port;
    uint32_t binding;
    bool legacy;
};
static const ble_uuid16_t cccd_uuid = BLE_UUID16_INIT(0x2902);

/* Only the NimBLE host task drives GAP/ATT and touches host. Application
 * tasks share a small mailbox; no lock is held across a NimBLE call or wait. */
enum phase { IDLE, CONNECTING, SECURING, EXCHANGE_MTU, SERVICE, CHARS, DESCRIPTOR, SUBSCRIBE, STREAM, CLOSING };
enum tx_state { TX_EMPTY, TX_QUEUED, TX_PENDING, TX_ACK };
static portMUX_TYPE lock = portMUX_INITIALIZER_UNLOCKED;
static struct ble_npl_event host_work;
static struct ble_npl_callout timer;
static bool events_initialized;
static struct {
    enum phase phase;
    bool pending, dialing, terminating, canceling, passkey_sent, allow_unsecured;
    uintptr_t epoch;
    int64_t setup_deadline;
    ble_addr_t peer;
    struct gatt_profile profile;
    uint16_t conn, start, end, last_chr, module_rx, module_tx, tx_desc_end, cccd;
    bool with_response;
} host = {.conn = BLE_HS_CONN_HANDLE_NONE};
static struct {
    bool active, ready, stopping;
    uintptr_t epoch;
    ble_addr_t peer;
    struct gatt_profile profile;
    bool allow_unsecured;
    uint32_t passkey_plus_one;
    size_t tx_payload;
    uint8_t rx[RX_CAP], tx[MAX_ATT_PAYLOAD];
    size_t rx_head, rx_len, tx_len;
    enum tx_state tx_state;
    int64_t tx_deadline, tx_allowed_at;
} io;

static void run_host(struct ble_npl_event *event);
static int gap_event(struct ble_gap_event *event, void *arg);

static void wake_host(void)
{
    ble_npl_eventq_put(nimble_port_get_dflt_eventq(), &host_work);
}

static void revoke_locked(void)
{
    io.stopping = true;
    io.ready = false;
    io.passkey_plus_one = 0;
    io.rx_head = io.rx_len = io.tx_len = 0;
    io.tx_state = TX_EMPTY;
    memset(io.rx, 0, sizeof(io.rx));
    memset(io.tx, 0, sizeof(io.tx));
}

static void close_link(void)
{
    portENTER_CRITICAL(&lock);
    revoke_locked();
    portEXIT_CRITICAL(&lock);
    host.phase = CLOSING;
    wake_host();
}

/* Host task only, outside the mailbox lock. Policy owns its own lock. */
static bool check_host_binding_or_close(void)
{
    if (host.profile.legacy || tail_services_raw_generation() == host.profile.binding) {
        return true;
    }
    close_link();
    return false;
}

static bool authorized(void)
{
    if (host.allow_unsecured) {
        return true; /* A per-attempt physical USB decision, not a fallback. */
    }
    struct ble_gap_conn_desc desc;
    return host.passkey_sent && ble_gap_conn_find(host.conn, &desc) == 0 &&
           desc.sec_state.encrypted && desc.sec_state.authenticated && desc.sec_state.key_size == 16;
}

static bool callback_current(uint16_t conn, void *arg, enum phase phase)
{
    if ((uintptr_t)arg != host.epoch || conn != host.conn || host.phase != phase) {
        return false;
    }
    portENTER_CRITICAL(&lock);
    bool stopping = io.stopping;
    portEXIT_CRITICAL(&lock);
    return !stopping;
}

static void next_phase(enum phase phase)
{
    host.phase = phase;
    host.pending = false;
    wake_host();
}

/* ATT peers may encode a Bluetooth-base UUID in either width. */
static bool uuid_matches(const ble_uuid_any_t *found, const ble_uuid_any_t *wanted)
{
    if (found->u.type == BLE_UUID_TYPE_128 && wanted->u.type == BLE_UUID_TYPE_16) {
        const uint8_t *bytes = found->u128.value;
        return !memcmp(bytes, bluetooth_base, 12) && !bytes[14] && !bytes[15] &&
               (bytes[12] | (uint16_t)bytes[13] << 8) == wanted->u16.value;
    }
    return !ble_uuid_cmp(&found->u, &wanted->u);
}

static int service_result(uint16_t conn, const struct ble_gatt_error *error,
                          const struct ble_gatt_svc *svc, void *arg)
{
    if (!callback_current(conn, arg, SERVICE)) {
        return 0;
    }
    if (!error->status && svc && !uuid_matches(&svc->uuid, &host.profile.service) && !host.profile.legacy) {
        return 0; /* Generic discovery enumerates services of both UUID widths. */
    }
    if (!error->status && svc && !host.start && svc->start_handle &&
        svc->start_handle < svc->end_handle && uuid_matches(&svc->uuid, &host.profile.service)) {
        host.start = svc->start_handle;
        host.end = svc->end_handle;
    } else if (error->status == BLE_HS_EDONE && host.start) {
        next_phase(CHARS);
    } else {
        close_link(); /* Missing, malformed, or ambiguous service. */
    }
    return 0;
}

static int char_result(uint16_t conn, const struct ble_gatt_error *error,
                       const struct ble_gatt_chr *chr, void *arg)
{
    if (!callback_current(conn, arg, CHARS)) {
        return 0;
    }
    if (error->status == BLE_HS_EDONE && host.module_rx && host.module_tx &&
        host.tx_desc_end > host.module_tx) {
        next_phase(DESCRIPTOR);
        return 0;
    }
    if (error->status || !chr || chr->def_handle <= host.start ||
        chr->def_handle <= host.last_chr || chr->val_handle <= chr->def_handle ||
        chr->val_handle > host.end) {
        close_link();
        return 0;
    }
    host.last_chr = chr->val_handle;
    /* Discovery is ordered by handle. Bound the notification characteristic's descriptors by the *next*
     * characteristic declaration, including unrelated characteristics. */
    if (host.module_tx && host.tx_desc_end == host.end) {
        host.tx_desc_end = chr->def_handle - 1;
    }
    if (uuid_matches(&chr->uuid, &host.profile.tx)) {
        /* A Write Command has no ATT result and can be dropped by a peer
         * that still answers subsequent requests. Keep it legacy-only. */
        const uint8_t writes = BLE_GATT_CHR_PROP_WRITE |
                               (host.profile.legacy ? BLE_GATT_CHR_PROP_WRITE_NO_RSP : 0);
        if (host.module_rx || !(chr->properties & writes)) {
            close_link();
            return 0;
        } else {
            host.module_rx = chr->val_handle;
            host.with_response = (chr->properties & BLE_GATT_CHR_PROP_WRITE) != 0;
        }
    }
    if (uuid_matches(&chr->uuid, &host.profile.rx)) {
        if (host.module_tx || !(chr->properties & BLE_GATT_CHR_PROP_NOTIFY)) {
            close_link();
        } else {
            host.module_tx = chr->val_handle;
            host.tx_desc_end = host.end;
        }
    }
    return 0;
}

static int descriptor_result(uint16_t conn, const struct ble_gatt_error *error, uint16_t value,
                             const struct ble_gatt_dsc *dsc, void *arg)
{
    if (!callback_current(conn, arg, DESCRIPTOR)) {
        return 0;
    }
    if (error->status == BLE_HS_EDONE && host.cccd && value == host.module_tx) {
        next_phase(SUBSCRIBE);
    } else if (error->status || !dsc || value != host.module_tx || dsc->handle <= host.module_tx ||
               dsc->handle > host.tx_desc_end) {
        close_link();
    } else if (!ble_uuid_cmp(&dsc->uuid.u, &cccd_uuid.u)) {
        if (host.cccd) {
            close_link();
        } else {
            host.cccd = dsc->handle;
        }
    }
    return 0;
}

static int subscribe_result(uint16_t conn, const struct ble_gatt_error *error,
                            struct ble_gatt_attr *attr, void *arg)
{
    if (!callback_current(conn, arg, SUBSCRIBE)) {
        return 0;
    }
    if (error->status || !attr || attr->handle != host.cccd || !authorized() ||
        esp_timer_get_time() >= host.setup_deadline) {
        close_link();
        return 0;
    }
    ble_npl_callout_stop(&timer);
    const uint16_t mtu = host.profile.legacy ? 0 : ble_att_mtu(host.conn);
    if (!check_host_binding_or_close()) {
        return 0;
    }
    host.phase = STREAM;
    portENTER_CRITICAL(&lock);
    const size_t payload = mtu > 3 ? mtu - 3U : DEFAULT_ATT_PAYLOAD;
    io.tx_payload = payload < MAX_ATT_PAYLOAD ? payload : MAX_ATT_PAYLOAD;
    io.ready = !io.stopping;
    portEXIT_CRITICAL(&lock);
    return 0;
}

static void ack_write(bool success, bool paced)
{
    int64_t now = esp_timer_get_time();
    if (!check_host_binding_or_close()) {
        return;
    }
    portENTER_CRITICAL(&lock);
    bool late = now >= io.tx_deadline;
    if (success && !late && io.ready && io.tx_state == TX_PENDING) {
        io.tx_state = TX_ACK;
        if (paced) {
            io.tx_allowed_at = now + NO_RSP_PACE_US;
        }
    }
    portEXIT_CRITICAL(&lock);
    if (!success || late) {
        close_link();
    }
}

static int write_result(uint16_t conn, const struct ble_gatt_error *error,
                        struct ble_gatt_attr *attr, void *arg)
{
    if (callback_current(conn, arg, STREAM)) {
        ack_write(!error->status && attr && attr->handle == host.module_rx && authorized(), false);
    }
    return 0;
}

static int command_barrier_result(uint16_t conn, const struct ble_gatt_error *error,
                                  struct ble_gatt_attr *attr, void *arg)
{
    if (callback_current(conn, arg, STREAM)) {
        uint8_t config[2];
        ack_write(!error->status && attr && attr->handle == host.cccd && attr->om &&
                  OS_MBUF_PKTLEN(attr->om) == sizeof(config) &&
                  !os_mbuf_copydata(attr->om, 0, sizeof(config), config) &&
                  config[0] == 1 && config[1] == 0 && authorized(), true);
    }
    return 0;
}

static void recv_notification(const struct ble_gap_event *event)
{
    if (event->notify_rx.conn_handle != host.conn || event->notify_rx.attr_handle != host.module_tx ||
        event->notify_rx.indication || (host.phase != STREAM && !(host.phase == SUBSCRIBE && host.pending)) ||
        !event->notify_rx.om) {
        return;
    }
    /* A peer can notify after applying 0x0001 but before returning its Write
     * Response. Buffer that output but don't expose it until the ACK arrives. */
    const struct os_mbuf *om = event->notify_rx.om;
    size_t len = OS_MBUF_PKTLEN(om);
    if (!authorized() || len > RX_CAP) {
        close_link();
        return;
    }
    if (!check_host_binding_or_close() || !len) {
        return;
    }
    portENTER_CRITICAL(&lock);
    bool overflow = false;
    if (!io.stopping) {
        size_t tail = (io.rx_head + io.rx_len) % RX_CAP;
        size_t first = len < RX_CAP - tail ? len : RX_CAP - tail;
        const size_t capacity = host.profile.legacy ? LEGACY_RX_CAP : RX_CAP;
        overflow = len > capacity - io.rx_len || os_mbuf_copydata(om, 0, first, io.rx + tail) ||
            (len > first && os_mbuf_copydata(om, first, len - first, io.rx));
        if (!overflow) {
            io.rx_len += len;
        }
    }
    portEXIT_CRITICAL(&lock);
    if (overflow) {
        close_link(); /* Do not silently drop stream bytes and continue. */
    }
}

static void pair_display(uint8_t action)
{
    if (host.phase != SECURING || host.allow_unsecured || host.passkey_sent ||
        action != BLE_SM_IOACT_DISP || esp_timer_get_time() >= host.setup_deadline) {
        close_link();
        return;
    }
    uint32_t sample = UINT32_MAX;
    const uint32_t limit = UINT32_MAX - UINT32_MAX % PASSKEY_COUNT;
    for (unsigned i = 0; i < 4 && sample >= limit; ++i) {
        sample = esp_random();
    }
    if (sample >= limit) {
        close_link();
        return;
    }
    struct ble_sm_io key = {.action = BLE_SM_IOACT_DISP, .passkey = sample % PASSKEY_COUNT};
    if (!check_host_binding_or_close()) {
        return;
    }
    if (ble_sm_inject_io(host.conn, &key)) {
        close_link();
        return;
    }
    host.passkey_sent = true;
    portENTER_CRITICAL(&lock);
    if (!io.stopping) {
        io.passkey_plus_one = key.passkey + 1;
    }
    portEXIT_CRITICAL(&lock);
}

static int gap_event(struct ble_gap_event *event, void *arg)
{
    if ((uintptr_t)arg != host.epoch) {
        return event->type == BLE_GAP_EVENT_REPEAT_PAIRING ? BLE_GAP_REPEAT_PAIRING_IGNORE : 0;
    }
    switch (event->type) {
    case BLE_GAP_EVENT_CONNECT: {
        host.dialing = false;
        if (event->connect.status) {
            close_link();
            break;
        }
        host.conn = event->connect.conn_handle;
        struct ble_gap_conn_desc desc;
        if (!callback_current(host.conn, arg, CONNECTING) || ble_gap_conn_find(host.conn, &desc) ||
            desc.peer_ota_addr.type != host.peer.type ||
            memcmp(desc.peer_ota_addr.val, host.peer.val, sizeof(host.peer.val))) {
            close_link();
        } else {
            next_phase(host.allow_unsecured ? SERVICE : SECURING);
        }
        break;
    }
    case BLE_GAP_EVENT_DISCONNECT:
        if (event->disconnect.conn.conn_handle == host.conn) {
            host.conn = BLE_HS_CONN_HANDLE_NONE;
            close_link();
        }
        break;
    case BLE_GAP_EVENT_TERM_FAILURE:
        if (host.phase == CLOSING && event->term_failure.conn_handle == host.conn) {
            /* ESP-IDF NimBLE leaves TERMINATING set on this event. A fresh
             * terminate is rejected; reset delivers GAP teardown instead. */
            ble_hs_sched_reset(BLE_HS_ECONTROLLER);
        }
        break;
    case BLE_GAP_EVENT_PASSKEY_ACTION:
        if (event->passkey.conn_handle == host.conn) {
            portENTER_CRITICAL(&lock);
            bool stopping = io.stopping;
            portEXIT_CRITICAL(&lock);
            if (!stopping) {
                pair_display(event->passkey.params.action);
            }
        }
        break;
    case BLE_GAP_EVENT_REPEAT_PAIRING:
        if (event->repeat_pairing.conn_handle == host.conn) {
            close_link();
        }
        return BLE_GAP_REPEAT_PAIRING_IGNORE;
    case BLE_GAP_EVENT_ENC_CHANGE:
        if (event->enc_change.conn_handle == host.conn && !host.allow_unsecured && host.phase != CLOSING) {
            if (event->enc_change.status || !authorized()) {
                close_link();
            } else if (host.phase == SECURING && check_host_binding_or_close()) {
                portENTER_CRITICAL(&lock);
                io.passkey_plus_one = 0;
                portEXIT_CRITICAL(&lock);
                next_phase(host.profile.legacy ? SERVICE : EXCHANGE_MTU);
            }
        }
        break;
    case BLE_GAP_EVENT_NOTIFY_RX:
        recv_notification(event);
        break;
    case BLE_GAP_EVENT_AUTHORIZE:
        /* The Android-facing server shares this host, not this session. */
        event->authorize.out_response = BLE_GAP_AUTHORIZE_REJECT;
        break;
    default:
        break;
    }
    return 0;
}

static void process_close(void)
{
    if (host.dialing && !host.canceling) {
        int rc = ble_gap_conn_cancel();
        host.canceling = rc == 0 || rc == BLE_HS_EALREADY;
    }
    if (host.conn != BLE_HS_CONN_HANDLE_NONE && !host.terminating) {
        int rc = ble_gap_terminate(host.conn, BLE_ERR_REM_USER_CONN_TERM);
        if (rc == BLE_HS_ENOTCONN) {
            host.conn = BLE_HS_CONN_HANDLE_NONE;
        } else {
            host.terminating = rc == 0 || rc == BLE_HS_EALREADY;
        }
    }
    if (host.dialing || host.conn != BLE_HS_CONN_HANDLE_NONE || ble_store_clear()) {
        (void)ble_npl_callout_reset(&timer, ble_npl_time_ms_to_ticks32(CLOSE_RETRY_MS));
        return; /* The GAP callback, not a cancel/terminate request, ends ownership. */
    }
    ble_npl_callout_stop(&timer);
    host.phase = IDLE;
    portENTER_CRITICAL(&lock);
    io.active = false;
    portEXIT_CRITICAL(&lock);
    ble_console_radio_release();
}

static void process_write(void)
{
    uint8_t data[MAX_ATT_PAYLOAD];
    size_t len = 0;
    int64_t now = esp_timer_get_time();
    portENTER_CRITICAL(&lock);
    bool expired = io.tx_state == TX_QUEUED && now >= io.tx_deadline;
    if (io.ready && io.tx_state == TX_QUEUED && !expired) {
        len = io.tx_len;
        memcpy(data, io.tx, len);
        io.tx_state = TX_PENDING;
    }
    portEXIT_CRITICAL(&lock);
    if (expired) {
        close_link();
        return;
    }
    if (!len) {
        return;
    }
    if (!authorized()) {
        close_link();
        return;
    }
    /* Explicit stop is linearized against this local mailbox check. */
    now = esp_timer_get_time();
    portENTER_CRITICAL(&lock);
    bool can_submit = io.ready && io.tx_state == TX_PENDING && now < io.tx_deadline;
    portEXIT_CRITICAL(&lock);
    /* The last generation sample is the Tailnet cutoff, outside the mailbox
     * lock. A later revocation does not recall a write claimed for submission. */
    if (!can_submit || !check_host_binding_or_close()) {
        return;
    }
    void *arg = (void *)host.epoch;
    int rc;
    if (host.with_response) {
        rc = ble_gattc_write_flat(host.conn, host.module_rx, data, len, write_result, arg);
    } else {
        /* A successful NimBLE Write Command can still be in the controller
         * queue. A following request on the same ATT bearer is a barrier:
         * never submit the next command until the peer has answered it. */
        rc = ble_gattc_write_no_rsp_flat(host.conn, host.module_rx, data, len);
        if (!rc) {
            rc = ble_gattc_read(host.conn, host.cccd, command_barrier_result, arg);
        }
    }
    if (rc) {
        close_link();
    }
}

static int mtu_result(uint16_t conn, const struct ble_gatt_error *error, uint16_t mtu, void *arg)
{
    (void)error;
    (void)mtu;
    if (callback_current(conn, arg, EXCHANGE_MTU)) {
        /* An unsupported exchange leaves the default ATT MTU usable. */
        next_phase(SERVICE);
    }
    return 0;
}

static void run_host(struct ble_npl_event *event)
{
    (void)event;
    portENTER_CRITICAL(&lock);
    bool active = io.active;
    bool stopping = io.stopping;
    if (active && host.phase == IDLE) {
        host.epoch = io.epoch;
        host.peer = io.peer;
        host.profile = io.profile;
        host.allow_unsecured = io.allow_unsecured;
    }
    portEXIT_CRITICAL(&lock);
    if (!active) {
        return;
    }
    if (stopping || host.phase == CLOSING) {
        host.phase = CLOSING;
        process_close();
        return;
    }
    if (host.phase == STREAM) {
        process_write();
        return;
    }
    if (host.phase != IDLE && esp_timer_get_time() >= host.setup_deadline) {
        close_link();
        return;
    }
    if (host.pending && host.phase != IDLE) {
        return;
    }
    if (host.phase >= SERVICE && !authorized()) {
        close_link();
        return;
    }
    if (!check_host_binding_or_close()) {
        return;
    }
    void *arg = (void *)host.epoch;
    int rc = 0;
    host.pending = true;
    switch (host.phase) {
    case IDLE: {
        uint8_t own_type;
        host.dialing = host.terminating = host.canceling = host.passkey_sent = false;
        host.start = host.end = host.last_chr = host.module_rx = host.module_tx = host.tx_desc_end = host.cccd = 0;
        host.setup_deadline = esp_timer_get_time() + SETUP_MS * 1000LL;
        if (!ble_hs_synced() || (!host.allow_unsecured &&
            !(ble_hs_cfg.sm_sc && ble_hs_cfg.sm_sc_only && ble_hs_cfg.sm_mitm)) ||
            ble_store_clear() || ble_hs_id_infer_auto(0, &own_type) ||
            ble_npl_callout_reset(&timer, ble_npl_time_ms_to_ticks32(SETUP_MS) + 1)) {
            close_link();
            return;
        }
        host.phase = CONNECTING;
        rc = ble_gap_connect(own_type, &host.peer, CONNECT_MS, NULL, gap_event, arg);
        host.dialing = rc == 0;
        break;
    }
    case SECURING:
        rc = ble_gap_security_initiate(host.conn);
        if (rc == BLE_HS_EALREADY) {
            rc = 0;
        }
        break;
    case EXCHANGE_MTU:
        if (!authorized()) {
            close_link();
        } else if (ble_gattc_exchange_mtu(host.conn, mtu_result, arg)) {
            next_phase(SERVICE);
        }
        break;
    case SERVICE:
        rc = host.profile.legacy ? ble_gattc_disc_svc_by_uuid(host.conn, &host.profile.service.u, service_result, arg) :
                                    ble_gattc_disc_all_svcs(host.conn, service_result, arg);
        break;
    case CHARS:
        rc = ble_gattc_disc_all_chrs(host.conn, host.start, host.end, char_result, arg);
        break;
    case DESCRIPTOR:
        rc = ble_gattc_disc_all_dscs(host.conn, host.module_tx, host.tx_desc_end, descriptor_result, arg);
        break;
    case SUBSCRIBE: {
        const uint8_t notify[] = {0x01, 0x00};
        rc = ble_gattc_write_flat(host.conn, host.cccd, notify, sizeof(notify), subscribe_result, arg);
        break;
    }
    default:
        break;
    }
    if (rc) {
        close_link();
    }
}

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    return -1;
}

static size_t bounded_length(const char *text, size_t limit)
{
    size_t n = 0;
    while (n < limit && text[n]) ++n;
    return n;
}

static bool parse_peer(const char *addr, bool random, ble_addr_t *peer)
{
    if (!addr || bounded_length(addr, 18) != 17) {
        return false;
    }
    peer->type = random ? BLE_ADDR_RANDOM : BLE_ADDR_PUBLIC;
    for (unsigned i = 0; i < sizeof(peer->val); ++i) {
        int hi = hex_nibble(addr[i * 3]);
        int lo = hex_nibble(addr[i * 3 + 1]);
        if (hi < 0 || lo < 0 || (i != 5 && addr[i * 3 + 2] != ':')) {
            return false;
        }
        peer->val[5 - i] = (hi << 4) | lo;
    }
    const uint8_t zero[6] = {0}, all_ff[6] = {255, 255, 255, 255, 255, 255};
    return memcmp(peer->val, zero, sizeof(zero)) && memcmp(peer->val, all_ff, sizeof(all_ff)) &&
           (!random || (peer->val[5] & 0xc0) != 0x80);
}

static bool parse_uuid(const char *text, ble_uuid_any_t *out)
{
    const size_t n = bounded_length(text, GATT_TUNNEL_UUID_TEXT_SIZE);
    uint8_t bytes[16];
    if (n == 4 || n == 8) {
        memcpy(bytes, bluetooth_base, sizeof(bytes));
        for (size_t i = 0; i < n; i += 2) {
            int hi = hex_nibble(text[i]), lo = hex_nibble(text[i + 1]);
            if (hi < 0 || lo < 0) return false;
            bytes[12 + (n - i) / 2 - 1] = (hi << 4) | lo;
        }
    } else if (n == 36) {
        for (size_t i = 0, byte = sizeof(bytes); i < n;) {
            if (i == 8 || i == 13 || i == 18 || i == 23) {
                if (text[i++] != '-') return false;
            }
            int hi = hex_nibble(text[i++]), lo = hex_nibble(text[i++]);
            if (hi < 0 || lo < 0) return false;
            bytes[--byte] = (hi << 4) | lo;
        }
    } else {
        return false;
    }
    if (!memcmp(bytes, bluetooth_base, 12) && !bytes[14] && !bytes[15]) {
        out->u16 = (ble_uuid16_t)BLE_UUID16_INIT(bytes[12] | (uint16_t)bytes[13] << 8);
    } else {
        out->u128.u.type = BLE_UUID_TYPE_128;
        memcpy(out->u128.value, bytes, sizeof(bytes));
    }
    return true;
}

static bool parse_config(const gatt_tunnel_config_t *config, ble_addr_t *peer, struct gatt_profile *profile)
{
    if (!config || !config->port || config->port == 23 || config->port == 80 ||
        !parse_peer(config->address, config->random_address, peer) ||
        !parse_uuid(config->service, &profile->service) || !parse_uuid(config->tx, &profile->tx) ||
        !parse_uuid(config->rx, &profile->rx)) {
        return false;
    }
    profile->port = config->port;
    return true;
}

bool gatt_tunnel_validate(const gatt_tunnel_config_t *config)
{
    ble_addr_t peer;
    struct gatt_profile profile = {0};
    return parse_config(config, &peer, &profile);
}

static int start_profile(ble_addr_t peer, const struct gatt_profile *profile, bool allow_unsecured)
{
    int rc = ble_console_radio_acquire();
    if (rc) {
        return rc;
    }
    if (!events_initialized) {
        struct ble_npl_eventq *queue = nimble_port_get_dflt_eventq();
        if (ble_npl_callout_init(&timer, queue, run_host, NULL)) {
            ble_console_radio_release();
            return -ENOMEM;
        }
        ble_npl_event_init(&host_work, run_host, NULL);
        events_initialized = true;
    }
    portENTER_CRITICAL(&lock);
    if (!++io.epoch) {
        ++io.epoch; /* Zero is never a claimable session. */
    }
    io.peer = peer;
    io.profile = *profile;
    io.allow_unsecured = allow_unsecured;
    io.active = true;
    io.stopping = false;
    io.tx_allowed_at = 0;
    portEXIT_CRITICAL(&lock);
    wake_host();
    return 0;
}

int gatt_tunnel_start(const gatt_tunnel_config_t *config, uint32_t binding)
{
    if (!binding) return -EINVAL;
    ble_addr_t peer;
    struct gatt_profile profile = {.binding = binding};
    return parse_config(config, &peer, &profile) ? start_profile(peer, &profile, false) : -EINVAL;
}

uint16_t gatt_tunnel_port(uintptr_t session, uint32_t binding)
{
    portENTER_CRITICAL(&lock);
    uint16_t port = io.ready && io.epoch == session && binding &&
                    (io.profile.legacy || io.profile.binding == binding) ? io.profile.port : 0;
    portEXIT_CRITICAL(&lock);
    return port;
}

int dx32_bridge_start(const char *addr, bool random, bool allow_unsecured)
{
    /* Legacy one-shot arm: retain its profile, 20-byte cap and security opt-in. */
    const struct gatt_profile profile = {
        .service.u16 = BLE_UUID16_INIT(0xffe0), .tx.u16 = BLE_UUID16_INIT(0xffe1),
        .rx.u16 = BLE_UUID16_INIT(0xffe2), .port = GATT_TUNNEL_DEFAULT_PORT, .legacy = true,
    };
    ble_addr_t peer;
    return parse_peer(addr, random, &peer) ? start_profile(peer, &profile, allow_unsecured) : -EINVAL;
}

bool gatt_tunnel_active(void)
{
    portENTER_CRITICAL(&lock);
    const bool active = io.active && !io.profile.legacy;
    portEXIT_CRITICAL(&lock);
    return active;
}

bool gatt_tunnel_ready_for(uint32_t binding)
{
    portENTER_CRITICAL(&lock);
    const bool ready = io.ready && !io.profile.legacy && io.profile.binding == binding;
    portEXIT_CRITICAL(&lock);
    return ready;
}

void gatt_tunnel_stop(void)
{
    portENTER_CRITICAL(&lock);
    const bool stop = io.active && !io.profile.legacy;
    if (stop) revoke_locked();
    portEXIT_CRITICAL(&lock);
    if (stop) wake_host();
}

bool dx32_bridge_active(void)
{
    portENTER_CRITICAL(&lock);
    bool active = io.active;
    portEXIT_CRITICAL(&lock);
    return active;
}

/* Application callers check a snapshot, then stop only that epoch. */
static bool check_session_binding_or_stop(uintptr_t session, uint32_t binding)
{
    if (!binding || tail_services_raw_generation() == binding) {
        return true;
    }
    dx32_bridge_stop_for(session);
    return false;
}

uintptr_t dx32_bridge_session(void)
{
    portENTER_CRITICAL(&lock);
    const uintptr_t session = io.ready ? io.epoch : 0;
    const uint32_t binding = io.profile.binding;
    portEXIT_CRITICAL(&lock);
    return session && check_session_binding_or_stop(session, binding) ? session : 0;
}

bool dx32_bridge_ready(void)
{
    return dx32_bridge_session() != 0;
}

static void stop_session(uintptr_t session, bool unconditional)
{
    portENTER_CRITICAL(&lock);
    bool active = io.active && (unconditional || (session && session == io.epoch));
    if (active) {
        revoke_locked();
    }
    portEXIT_CRITICAL(&lock);
    if (active) {
        wake_host();
    }
}

void dx32_bridge_stop(void)
{
    stop_session(0, true); /* The physical owner can also cancel setup. */
}

void dx32_bridge_stop_for(uintptr_t session)
{
    stop_session(session, false);
}

bool dx32_bridge_take_passkey(uint32_t *passkey)
{
    if (!passkey) {
        return false;
    }
    portENTER_CRITICAL(&lock);
    uint32_t pending = io.passkey_plus_one;
    const uint32_t binding = io.profile.binding; /* Legacy attempts have no Tailnet binding. */
    io.passkey_plus_one = 0;
    portEXIT_CRITICAL(&lock);
    if (!pending || (binding && binding != tail_services_raw_generation())) {
        return false;
    }
    *passkey = pending - 1;
    return true;
}

static int64_t io_deadline(uint32_t timeout_ms)
{
    return esp_timer_get_time() + (timeout_ms < MAX_IO_MS ? timeout_ms : MAX_IO_MS) * 1000LL;
}

int dx32_bridge_read_for(uintptr_t session, uint8_t *data, size_t len, uint32_t timeout_ms)
{
    if (!len || !data) {
        return len ? -EINVAL : 0;
    }
    int64_t deadline = io_deadline(timeout_ms);
    for (;;) {
        portENTER_CRITICAL(&lock);
        if (io.ready && io.epoch == session && io.profile.binding) {
            const uint32_t binding = io.profile.binding;
            portEXIT_CRITICAL(&lock);
            if (!check_session_binding_or_stop(session, binding)) {
                return -ENOTCONN;
            }
            portENTER_CRITICAL(&lock);
        }
        if (!io.ready || io.epoch != session) {
            portEXIT_CRITICAL(&lock);
            return -ENOTCONN;
        }
        size_t count = len < io.rx_len ? len : io.rx_len;
        if (count) {
            size_t first = count < RX_CAP - io.rx_head ? count : RX_CAP - io.rx_head;
            memcpy(data, io.rx + io.rx_head, first);
            if (count > first) {
                memcpy(data + first, io.rx, count - first);
            }
            io.rx_head = (io.rx_head + count) % RX_CAP;
            io.rx_len -= count;
            portEXIT_CRITICAL(&lock);
            return count;
        }
        portEXIT_CRITICAL(&lock);
        if (esp_timer_get_time() >= deadline) {
            return 0;
        }
        vTaskDelay(1);
    }
}

static int tx_submit_until(uintptr_t session, const uint8_t *data, size_t len, int64_t deadline)
{
    portENTER_CRITICAL(&lock);
    int count = 0;
    const int64_t now = esp_timer_get_time();
    if (!io.ready || io.epoch != session) {
        count = -ENOTCONN;
    } else if (io.tx_state != TX_EMPTY) {
        count = -EBUSY;
    } else if (now >= deadline) {
        count = -ETIMEDOUT;
    } else if (now >= io.tx_allowed_at) {
        count = len < io.tx_payload ? len : io.tx_payload;
        memcpy(io.tx, data, count);
        io.tx_len = count;
        io.tx_deadline = deadline;
        io.tx_state = TX_QUEUED;
    }
    portEXIT_CRITICAL(&lock);
    if (count > 0) wake_host();
    return count;
}

int gatt_tunnel_tx_submit(uintptr_t session, const uint8_t *data, size_t len, uint32_t timeout_ms)
{
    if (!data || !len || !timeout_ms) return -EINVAL;
    return tx_submit_until(session, data, len, io_deadline(timeout_ms));
}

int gatt_tunnel_tx_poll(uintptr_t session)
{
    int count = 0;
    portENTER_CRITICAL(&lock);
    if (!io.ready || io.epoch != session) {
        count = -ENOTCONN;
    } else if (io.tx_state == TX_EMPTY) {
        count = -EINVAL;
    } else if (io.tx_state == TX_ACK) {
        count = io.tx_len;
        io.tx_state = TX_EMPTY;
    } else if (esp_timer_get_time() >= io.tx_deadline) {
        revoke_locked();
        count = -ETIMEDOUT;
    }
    portEXIT_CRITICAL(&lock);
    if (count == -ETIMEDOUT) wake_host();
    return count;
}

int dx32_bridge_write_for(uintptr_t session, const uint8_t *data, size_t len, uint32_t timeout_ms)
{
    if (!len || !data) return len ? -EINVAL : 0;
    const int64_t deadline = io_deadline(timeout_ms);
    int n;
    while (!(n = tx_submit_until(session, data, len, deadline))) vTaskDelay(1);
    if (n < 0) return n == -ETIMEDOUT && !timeout_ms ? -EAGAIN : n;
    do {
        vTaskDelay(1);
        n = gatt_tunnel_tx_poll(session);
    } while (!n);
    return n;
}

int dx32_bridge_read(uint8_t *data, size_t len, uint32_t timeout_ms)
{
    return dx32_bridge_read_for(dx32_bridge_session(), data, len, timeout_ms);
}

int dx32_bridge_write(const uint8_t *data, size_t len, uint32_t timeout_ms)
{
    return dx32_bridge_write_for(dx32_bridge_session(), data, len, timeout_ms);
}
