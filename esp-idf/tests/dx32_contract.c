/* SPDX-License-Identifier: Apache-2.0 */
#include "dx32_bridge.h"
#include "gatt_tunnel.h"
#include "tail_services.h"
#include "dx32_fake_sdk.h"
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

static int64_t now;
static bool leased, synced = true, connected, dialing;
static unsigned connects, cancels, terminates, smp, injected, stores;
static struct ble_npl_eventq eventq;
static struct ble_npl_event *work;
static struct ble_npl_callout *alarm;
static ble_addr_t requested, actual;
struct ble_hs_cfg ble_hs_cfg = {1, 1, 1};
static struct ble_gap_sec_state security;
static struct { ble_gap_event_fn *fn; void *arg; } gap;
static struct { ble_gatt_disc_svc_fn *fn; void *arg; } svc;
static struct { ble_gatt_chr_fn *fn; void *arg; } chr;
static struct { ble_gatt_dsc_fn *fn; void *arg; } dsc;
static struct { ble_gatt_attr_fn *fn; void *arg; uint16_t handle; } wr;
static const uint16_t link = 7;
static unsigned write_count, response_count, no_response_count;
static uint8_t output[1024];
static size_t output_len;
static bool auto_respond, respond_to_barrier, stop_during_auth, fail_alarm_alloc = true;
static unsigned resets, barriers;
static bool generic;
static uint32_t raw_binding;
static uint32_t renew_during_auth;
static const ble_uuid_any_t custom_service = {.u128 = {{BLE_UUID_TYPE_128},
    {0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0xd6, 0x88, 0xc8, 0x49, 0x2b, 0x0a, 0x87, 0x4f, 0x9d, 0x3b}}};
static const gatt_tunnel_config_t generic_profile = {.address = "C1:20:00:00:00:01", .random_address = true,
    .service = "3b9d4f87-0a2b-49c8-88d6-112233445566", .tx = "fFa1", .rx = "ffA2", .port = 4324};

static void drain(void)
{
    for (unsigned i = 0; i < 32; ++i) {
        if (work && work->queued) {
            work->queued = false;
            work->cb(work);
        } else if (alarm && alarm->due && now >= alarm->due) {
            alarm->due = 0;
            alarm->ev.cb(&alarm->ev);
        } else if (auto_respond && wr.fn && wr.handle == 12) {
            ble_gatt_attr_fn *fn = wr.fn;
            struct ble_gatt_attr attr = {.handle = wr.handle};
            wr.fn = NULL;
            assert(fn(link, &(struct ble_gatt_error){0}, &attr, wr.arg) == 0);
        } else if (respond_to_barrier && wr.fn && wr.handle == 15 && dx32_bridge_ready()) {
            ble_gatt_attr_fn *fn = wr.fn;
            struct os_mbuf value = {(const uint8_t[]){1, 0}, 2};
            struct ble_gatt_attr attr = {.handle = wr.handle, .om = &value};
            wr.fn = NULL;
            assert(fn(link, &(struct ble_gatt_error){0}, &attr, wr.arg) == 0);
        } else {
            return;
        }
    }
    assert(!"host spin");
}

void vTaskDelay(unsigned ticks) { now += (int64_t)ticks * 1000; drain(); }
int64_t esp_timer_get_time(void) { return now; }
uint32_t esp_random(void) { return 414213; }
uint32_t tail_services_raw_generation(void) { return raw_binding; }
int ble_console_radio_acquire(void)
{
    if (!synced) return -EAGAIN;
    if (leased) return -EBUSY;
    leased = true;
    return 0;
}
void ble_console_radio_release(void) { assert(leased && !connected && !dialing); leased = false; }
struct ble_npl_eventq *nimble_port_get_dflt_eventq(void) { return &eventq; }
void ble_npl_event_init(struct ble_npl_event *ev, void (*cb)(struct ble_npl_event *), void *arg)
{
    (void)arg;
    ev->cb = cb;
}
void ble_npl_eventq_put(struct ble_npl_eventq *q, struct ble_npl_event *ev)
{
    assert(q == &eventq);
    work = ev;
    ev->queued = true;
}
int ble_npl_callout_init(struct ble_npl_callout *co, struct ble_npl_eventq *q,
                          void (*cb)(struct ble_npl_event *), void *arg)
{
    assert(q == &eventq);
    if (fail_alarm_alloc) return 1;
    ble_npl_event_init(&co->ev, cb, arg);
    alarm = co;
    return 0;
}
int ble_npl_callout_reset(struct ble_npl_callout *co, uint32_t ticks)
{
    co->due = now + (int64_t)ticks * 1000;
    return 0;
}
void ble_npl_callout_stop(struct ble_npl_callout *co) { co->due = 0; }
uint32_t ble_npl_time_ms_to_ticks32(uint32_t ms) { return ms; }
int ble_hs_synced(void) { return synced; }
void ble_hs_sched_reset(int reason) { assert(reason == BLE_HS_ECONTROLLER && leased); ++resets; }
int ble_hs_id_infer_auto(int privacy, uint8_t *addr) { assert(!privacy); *addr = 1; return 0; }
int ble_store_clear(void) { ++stores; return 0; }
int ble_gap_connect(uint8_t own, const ble_addr_t *peer, int32_t ms,
                    const struct ble_gap_conn_params *params, ble_gap_event_fn *fn, void *arg)
{
    assert(own == 1 && ms > 0 && ms <= 15000 && !params && leased && !connected && !dialing);
    ++connects;
    dialing = true;
    actual = requested = *peer;
    gap.fn = fn;
    gap.arg = arg;
    return 0;
}
int ble_gap_conn_cancel(void) { assert(dialing); ++cancels; return 0; }
int ble_gap_conn_find(uint16_t conn, struct ble_gap_conn_desc *desc)
{
    if (!connected || conn != link) return BLE_HS_ENOTCONN;
    if (stop_during_auth) {
        stop_during_auth = false;
        dx32_bridge_stop_for(dx32_bridge_session());
    }
    if (renew_during_auth) {
        raw_binding = renew_during_auth;
        renew_during_auth = 0;
    }
    *desc = (struct ble_gap_conn_desc){link, actual, security};
    return 0;
}
int ble_gap_terminate(uint16_t conn, uint8_t reason)
{
    assert(conn == link && connected && reason == BLE_ERR_REM_USER_CONN_TERM);
    ++terminates;
    return 0;
}
int ble_gap_security_initiate(uint16_t conn) { assert(conn == link && connected); ++smp; return 0; }
int ble_sm_inject_io(uint16_t conn, struct ble_sm_io *io)
{
    assert(conn == link && io->action == BLE_SM_IOACT_DISP && io->passkey == 414213);
    ++injected;
    return 0;
}
int ble_uuid_cmp(const ble_uuid_t *a, const ble_uuid_t *b)
{
    if (a->type != b->type) return 1;
    if (a->type == BLE_UUID_TYPE_128) {
        return memcmp(((const ble_uuid128_t *)a)->value, ((const ble_uuid128_t *)b)->value, 16);
    }
    assert(a->type == 16);
    return ((const ble_uuid16_t *)a)->value != ((const ble_uuid16_t *)b)->value;
}
int os_mbuf_copydata(const struct os_mbuf *om, int offset, int len, void *dst)
{
    assert(offset >= 0 && len >= 0 && (size_t)(offset + len) <= om->len);
    memcpy(dst, om->bytes + offset, (size_t)len);
    return 0;
}
uint16_t ble_att_mtu(uint16_t conn) { assert(conn == link); return 64; }
int ble_gattc_exchange_mtu(uint16_t conn, ble_gatt_mtu_fn *cb, void *arg)
{
    assert(conn == link); cb(conn, &(struct ble_gatt_error){0}, 64, arg); return 0;
}
int ble_gattc_disc_svc_by_uuid(uint16_t conn, const ble_uuid_t *uuid, ble_gatt_disc_svc_fn *fn, void *arg)
{
    assert(conn == link && !generic && !ble_uuid_cmp(uuid, &(ble_uuid16_t)BLE_UUID16_INIT(0xffe0).u));
    svc.fn = fn;
    svc.arg = arg;
    return 0;
}
int ble_gattc_disc_all_svcs(uint16_t conn, ble_gatt_disc_svc_fn *fn, void *arg)
{
    assert(conn == link && generic);
    svc.fn = fn;
    svc.arg = arg;
    return 0;
}
int ble_gattc_disc_all_chrs(uint16_t conn, uint16_t start, uint16_t end, ble_gatt_chr_fn *fn, void *arg)
{
    assert(conn == link && start == 10 && end == 19);
    chr.fn = fn;
    chr.arg = arg;
    return 0;
}
int ble_gattc_disc_all_dscs(uint16_t conn, uint16_t start, uint16_t end, ble_gatt_dsc_fn *fn, void *arg)
{
    assert(conn == link && start == 14 && end == 16);
    dsc.fn = fn;
    dsc.arg = arg;
    return 0;
}
static void collect(const void *data, uint16_t len)
{
    assert(len <= (generic ? 61 : 20) && len <= sizeof(output) - output_len);
    memcpy(output + output_len, data, len);
    output_len += len;
    ++write_count;
}
int ble_gattc_write_flat(uint16_t conn, uint16_t handle, const void *data, uint16_t len,
                         ble_gatt_attr_fn *fn, void *arg)
{
    assert(conn == link && !wr.fn);
    wr.fn = fn;
    wr.arg = arg;
    wr.handle = handle;
    if (handle == 15) {
        static const uint8_t cccd[] = {1, 0};
        assert(len == sizeof(cccd) && !memcmp(data, cccd, sizeof(cccd)));
    } else {
        assert(handle == 12);
        ++response_count;
        collect(data, len);
    }
    return 0;
}
int ble_gattc_write_no_rsp_flat(uint16_t conn, uint16_t handle, const void *data, uint16_t len)
{
    assert(conn == link && handle == 12);
    ++no_response_count;
    collect(data, len);
    return 0;
}

int ble_gattc_read(uint16_t conn, uint16_t handle, ble_gatt_attr_fn *fn, void *arg)
{
    assert(conn == link && handle == 15 && !wr.fn);
    ++barriers;
    wr.fn = fn;
    wr.arg = arg;
    wr.handle = handle;
    return 0;
}

static void address_lease_cancel(void)
{
    assert(dx32_bridge_start("DX32", false, true) == -EINVAL);
    assert(!dx32_bridge_active() && !leased);
    synced = false;
    assert(dx32_bridge_start("C2:12:AB:00:01:FE", true, true) == -EAGAIN);
    synced = true;
    assert(dx32_bridge_start("C2:12:AB:00:01:FE", true, true) == -ENOMEM);
    assert(!dx32_bridge_active() && !leased && connects == 0);
    fail_alarm_alloc = false;
    assert(dx32_bridge_start("C2:12:AB:00:01:FE", true, true) == 0);
    assert(dx32_bridge_active() && !dx32_bridge_ready());
    assert(dx32_bridge_start("06:05:04:03:02:01", false, true) == -EBUSY);
    drain();
    assert(connects == 1 && requested.type == BLE_ADDR_RANDOM && leased && dialing);
    assert(!memcmp(requested.val, (uint8_t[]){0xfe, 1, 0, 0xab, 0x12, 0xc2}, 6));
    dx32_bridge_stop();
    drain();
    assert(cancels == 1 && dx32_bridge_active() && leased);
    dialing = false;
    struct ble_gap_event error = {.type = BLE_GAP_EVENT_CONNECT, .connect.status = 1};
    gap.fn(&error, gap.arg);
    drain();
    assert(!dx32_bridge_active() && !leased);
}

static void connect_peer(bool unsecured, bool matches)
{
    svc.fn = NULL;
    chr.fn = NULL;
    dsc.fn = NULL;
    wr.fn = NULL;
    auto_respond = false;
    security = (struct ble_gap_sec_state){0};
    assert(dx32_bridge_start("06:05:04:03:02:01", false, unsecured) == 0);
    drain();
    assert(requested.type == BLE_ADDR_PUBLIC && dialing && !connected);
    assert(!memcmp(requested.val, (uint8_t[]){1, 2, 3, 4, 5, 6}, 6));
    dialing = false;
    connected = true;
    if (!matches) actual.type = BLE_ADDR_RANDOM;
    struct ble_gap_event event = {.type = BLE_GAP_EVENT_CONNECT, .connect.conn_handle = link};
    assert(gap.fn(&event, gap.arg) == 0);
    drain();
}

static void disconnect_peer(void)
{
    assert(connected);
    connected = false;
    struct ble_gap_event event = {.type = BLE_GAP_EVENT_DISCONNECT, .disconnect.conn.conn_handle = link};
    assert(gap.fn(&event, gap.arg) == 0);
    drain();
    assert(!dx32_bridge_active() && !dx32_bridge_ready() && !leased);
}

static void stop_recovers_termination_failure(void)
{
    connect_peer(true, true);
    unsigned start = terminates;
    dx32_bridge_stop();
    drain();
    assert(terminates == start + 1 && leased);
    struct ble_gap_event failed = {.type = BLE_GAP_EVENT_TERM_FAILURE, .term_failure.conn_handle = link};
    assert(gap.fn(&failed, gap.arg) == 0);
    drain();
    assert(terminates == start + 1 && resets == 1 && leased);
    disconnect_peer();
}

static void service(int status, uint16_t start, uint16_t end)
{
    assert(svc.fn);
    const struct ble_gatt_svc item = {start, end, generic ? custom_service :
                                      (ble_uuid_any_t){.u16 = BLE_UUID16_INIT(0xffe0)}};
    assert(svc.fn(link, &(struct ble_gatt_error){status, 0}, status ? NULL : &item, svc.arg) == 0);
}

static void characteristic(uint16_t uuid, uint8_t props, uint16_t def, uint16_t value)
{
    assert(chr.fn);
    const struct ble_gatt_chr item = {def, value, props, {.u16 = BLE_UUID16_INIT(uuid)}};
    assert(chr.fn(link, &(struct ble_gatt_error){0}, &item, chr.arg) == 0);
}

static void browse(uint8_t write_props)
{
    assert(svc.fn && !chr.fn && !dx32_bridge_ready());
    service(0, 10, 19);
    drain();
    assert(!chr.fn); /* Must wait for the whole FFE0 search. */
    service(BLE_HS_EDONE, 0, 0);
    drain();
    characteristic(0xffe1, write_props, 11, 12);
    characteristic(0xffe2, BLE_GATT_CHR_PROP_NOTIFY, 13, 14);
    characteristic(0xffe3, BLE_GATT_CHR_PROP_NOTIFY, 17, 18);
    assert(chr.fn(link, &(struct ble_gatt_error){BLE_HS_EDONE, 0}, NULL, chr.arg) == 0);
    drain();
    assert(dsc.fn && !wr.fn);
}

static void descriptor(int status, uint16_t handle)
{
    const struct ble_gatt_dsc item = {handle, {.u16 = BLE_UUID16_INIT(0x2902)}};
    assert(dsc.fn(link, &(struct ble_gatt_error){status, 0}, 14, status ? NULL : &item, dsc.arg) == 0);
}

static void subscribe(void)
{
    descriptor(0, 15);
    descriptor(BLE_HS_EDONE, 0);
    drain();
    assert(wr.fn && wr.handle == 15 && !dx32_bridge_ready());
}

static void ack(int status)
{
    ble_gatt_attr_fn *fn = wr.fn;
    wr.fn = NULL;
    struct ble_gatt_attr attr = {.handle = wr.handle};
    assert(fn(link, &(struct ble_gatt_error){status, 0}, &attr, wr.arg) == 0);
    drain();
}

static void notify(ble_gap_event_fn *fn, void *arg, uint16_t attribute, bool indication,
                   const uint8_t *data, size_t len)
{
    struct os_mbuf mbuf = {data, len};
    struct ble_gap_event event = {.type = BLE_GAP_EVENT_NOTIFY_RX,
        .notify_rx = {link, attribute, indication, &mbuf}};
    assert(fn(&event, arg) == 0);
}

static void encryption_event(int status)
{
    struct ble_gap_event event = {.type = BLE_GAP_EVENT_ENC_CHANGE, .enc_change = {status, link}};
    assert(gap.fn(&event, gap.arg) == 0);
    drain();
}

static void wrong_address_and_secure_default(void)
{
    unsigned start = terminates;
    connect_peer(true, false);
    assert(terminates == ++start && !svc.fn);
    disconnect_peer();
    unsigned security_calls = smp;
    connect_peer(false, true);
    assert(smp == security_calls + 1 && !svc.fn);
    security = (struct ble_gap_sec_state){1, 0, 16};
    encryption_event(0);
    assert(!svc.fn && terminates == ++start);
    disconnect_peer();

    connect_peer(false, true);
    assert(!svc.fn);
    struct ble_gap_event event = {.type = BLE_GAP_EVENT_PASSKEY_ACTION,
        .passkey = {link, {BLE_SM_IOACT_DISP}}};
    assert(gap.fn(&event, gap.arg) == 0 && injected == 1);
    uint32_t passkey = 0;
    assert(dx32_bridge_take_passkey(&passkey) && passkey == 414213);
    assert(!dx32_bridge_take_passkey(&passkey) && !svc.fn);
    security = (struct ble_gap_sec_state){1, 1, 16};
    encryption_event(0);
    browse(BLE_GATT_CHR_PROP_WRITE);
    subscribe();
    ack(0);
    assert(dx32_bridge_ready());
    security.encrypted = 0;
    encryption_event(0);
    assert(!dx32_bridge_ready() && terminates == ++start);
    disconnect_peer();
}

static void revoke_before_att_cutoff(void)
{
    connect_peer(false, true);
    struct ble_gap_event event = {.type = BLE_GAP_EVENT_PASSKEY_ACTION,
        .passkey = {link, {BLE_SM_IOACT_DISP}}};
    assert(gap.fn(&event, gap.arg) == 0);
    security = (struct ble_gap_sec_state){1, 1, 16};
    encryption_event(0);
    browse(BLE_GATT_CHR_PROP_WRITE);
    subscribe();
    ack(0);
    stop_during_auth = true;
    const uint8_t byte = 0x7f;
    unsigned before = write_count;
    assert(dx32_bridge_write(&byte, 1, 10) == -ENOTCONN);
    assert(write_count == before && !dx32_bridge_ready());
    disconnect_peer();
}

static void unique_characteristics_and_descriptor_bounds(void)
{
    unsigned start = terminates;
    connect_peer(true, true);
    service(0, 10, 19);
    service(0, 30, 39);
    drain();
    assert(!chr.fn && terminates == ++start);
    disconnect_peer();

    connect_peer(true, true);
    service(0, 10, 19);
    service(BLE_HS_EDONE, 0, 0);
    drain();
    characteristic(0xffe1, BLE_GATT_CHR_PROP_NOTIFY, 11, 12); /* Swapped module direction. */
    drain();
    assert(!dsc.fn && terminates == ++start);
    disconnect_peer();

    connect_peer(true, true);
    browse(BLE_GATT_CHR_PROP_WRITE);
    descriptor(0, 19); /* A CCCD on the unrelated FFE3, not FFE2. */
    drain();
    assert(!wr.fn && terminates == ++start);
    disconnect_peer();

    connect_peer(true, true);
    browse(BLE_GATT_CHR_PROP_WRITE);
    descriptor(0, 15);
    descriptor(0, 16);
    drain();
    assert(!wr.fn && terminates == ++start);
    disconnect_peer();

    connect_peer(true, true);
    browse(BLE_GATT_CHR_PROP_WRITE);
    subscribe();
    ack(9);
    assert(!dx32_bridge_ready() && terminates == ++start);
    disconnect_peer();
}

static void bytes_writes_and_connection_epochs(void)
{
    const uint8_t shell[] = {0x1b, '[', 'A', '\r', '\n', '\t', 0, 0xff, 'm', 's', 'h', '>'};
    uint8_t buffer[64] = {0}, request[46];
    for (size_t i = 0; i < sizeof(request); ++i) request[i] = (uint8_t)i;
    unsigned before = response_count;
    connect_peer(true, true);
    browse(BLE_GATT_CHR_PROP_WRITE | BLE_GATT_CHR_PROP_WRITE_NO_RSP);
    subscribe();
    notify(gap.fn, gap.arg, 14, false, shell, sizeof(shell)); /* Before CCCD response. */
    assert(dx32_bridge_read(buffer, sizeof(buffer), 0) == -ENOTCONN);
    ack(0);
    assert(dx32_bridge_ready());
    uintptr_t first_session = dx32_bridge_session();
    assert(first_session);
    notify(gap.fn, gap.arg, 12, false, shell, sizeof(shell));
    notify(gap.fn, gap.arg, 14, true, shell, sizeof(shell));
    assert(dx32_bridge_read(buffer, 4, 0) == 4);
    assert(dx32_bridge_read(buffer + 4, sizeof(buffer) - 4, 0) == (int)sizeof(shell) - 4);
    assert(!memcmp(buffer, shell, sizeof(shell)) && dx32_bridge_read(buffer, 1, 1) == 0);
    assert(dx32_bridge_write(request, sizeof(request), 0) == -EAGAIN && response_count == before);
    auto_respond = true;
    for (size_t offset = 0; offset < sizeof(request); ) {
        int n = dx32_bridge_write(request + offset, sizeof(request) - offset, 10);
        assert(n == (offset < 40 ? 20 : 6));
        offset += (size_t)n;
    }
    assert(response_count == before + 3 && no_response_count == 0);
    assert(output_len == sizeof(request) && !memcmp(output, request, sizeof(request)));

    auto_respond = false;
    notify(gap.fn, gap.arg, 14, false, shell, sizeof(shell));
    unsigned terminate_count = terminates;
    assert(dx32_bridge_write(request, 1, 3) == -ETIMEDOUT);
    drain();
    assert(!dx32_bridge_ready() && terminates == terminate_count + 1 && leased && wr.fn);
    ble_gap_event_fn *old_gap = gap.fn;
    void *old_gap_arg = gap.arg;
    ble_gatt_attr_fn *old_write = wr.fn;
    void *old_write_arg = wr.arg;
    disconnect_peer();

    connect_peer(true, true);
    browse(BLE_GATT_CHR_PROP_WRITE_NO_RSP);
    subscribe();
    ack(0);
    assert(dx32_bridge_session() && dx32_bridge_session() != first_session);
    assert(dx32_bridge_read_for(first_session, buffer, 1, 0) == -ENOTCONN);
    assert(dx32_bridge_write_for(first_session, request, 1, 10) == -ENOTCONN);
    dx32_bridge_stop_for(first_session);
    assert(dx32_bridge_ready());
    notify(old_gap, old_gap_arg, 14, false, shell, sizeof(shell));
    struct ble_gatt_attr old_attr = {.handle = 12};
    assert(old_write(link, &(struct ble_gatt_error){0}, &old_attr, old_write_arg) == 0);
    assert(dx32_bridge_read(buffer, sizeof(buffer), 0) == 0);
    respond_to_barrier = true;
    assert(dx32_bridge_write(request, 1, 10) == 1 && no_response_count == 1);
    assert(dx32_bridge_write(request + 1, 1, 2) == -ETIMEDOUT && dx32_bridge_ready());
    assert(no_response_count == 1);
    assert(dx32_bridge_write(request + 1, 1, 100) == 1 && no_response_count == 2);
    assert(barriers == 2);

    uint8_t burst[512] = {0};
    notify(gap.fn, gap.arg, 14, false, burst, sizeof(burst));
    notify(gap.fn, gap.arg, 14, false, shell, 1);
    drain();
    assert(!dx32_bridge_ready() && dx32_bridge_read(buffer, 1, 0) == -ENOTCONN);
    disconnect_peer();

    connect_peer(true, true);
    browse(BLE_GATT_CHR_PROP_WRITE_NO_RSP);
    subscribe();
    ack(0);
    respond_to_barrier = false;
    assert(dx32_bridge_write(request, 1, 5) == -ETIMEDOUT);
    assert(barriers == 3 && no_response_count == 3 && !dx32_bridge_ready());
    assert(dx32_bridge_write(request + 1, 1, 100) == -ENOTCONN && no_response_count == 3);
    drain();
    disconnect_peer();
}

static size_t load_capture(const char *path, uint8_t *data, size_t capacity)
{
    FILE *in = fopen(path, "rb");
    assert(in);
    size_t count = fread(data, 1, capacity, in);
    assert(fgetc(in) == EOF && !ferror(in));
    assert(!fclose(in));
    return count;
}

/* Replay independently captured Renode USART1 bytes through the actual
 * central's ATT callbacks. The fixture models radio/GATT, not the MSH. */
static void replay_msh(int count, char **files)
{
    assert(count > 0 && count % 2 == 0);
    connect_peer(true, true);
    browse(BLE_GATT_CHR_PROP_WRITE);
    subscribe();
    ack(0);
    const uintptr_t session = dx32_bridge_session();
    assert(session);
    auto_respond = true;
    for (int step = 0; step < count; step += 2) {
        uint8_t input[128], expected[4096], data[37];
        size_t sent = load_capture(files[step], input, sizeof(input));
        size_t received = load_capture(files[step + 1], expected, sizeof(expected));
        output_len = 0;
        for (size_t i = 0; i < sent;) {
            int n = dx32_bridge_write_for(session, input + i, sent - i, 10);
            assert(n > 0);
            i += (size_t)n;
        }
        assert(output_len == sent && !memcmp(output, input, sent));
        for (size_t i = 0; i < received;) {
            size_t end = received - i > 83 ? i + 83 : received;
            for (size_t j = i; j < end;) {
                size_t n = end - j > 17 ? 17 : end - j;
                notify(gap.fn, gap.arg, 14, false, expected + j, n);
                j += n;
            }
            while (i < end) {
                int n = dx32_bridge_read_for(session, data, sizeof(data), 0);
                assert(n > 0 && (size_t)n <= end - i && !memcmp(data, expected + i, (size_t)n));
                i += (size_t)n;
            }
        }
        assert(dx32_bridge_read_for(session, data, sizeof(data), 0) == 0);
    }
    disconnect_peer();
    printf("DX32 MSH replay PASS: %d real UART captures through scripted GATT\n", count / 2);
}

static void begin_generic(const gatt_tunnel_config_t *config)
{
    generic = true;
    svc.fn = NULL;
    chr.fn = NULL;
    dsc.fn = NULL;
    wr.fn = NULL;
    assert(gatt_tunnel_start(config, raw_binding) == 0);
    drain();
    assert(requested.type == BLE_ADDR_RANDOM && requested.val[5] == 0xc1);
    dialing = false;
    connected = true;
    security = (struct ble_gap_sec_state){0};
    struct ble_gap_event event = {.type = BLE_GAP_EVENT_CONNECT, .connect = {0, link}};
    gap.fn(&event, gap.arg);
    drain();
    assert(!svc.fn && !dx32_bridge_ready());
}

static void display_generic_passkey(void)
{
    struct ble_gap_event event = {.type = BLE_GAP_EVENT_PASSKEY_ACTION, .passkey = {link, {BLE_SM_IOACT_DISP}}};
    assert(gap.fn(&event, gap.arg) == 0);
}

static void connect_generic(const gatt_tunnel_config_t *config)
{
    begin_generic(config);
    display_generic_passkey();
    security = (struct ble_gap_sec_state){1, 1, 16};
    encryption_event(0);
    const struct ble_gatt_svc decoy = {1, 9, {.u16 = BLE_UUID16_INIT(0xffe0)}};
    svc.fn(link, &(struct ble_gatt_error){0}, &decoy, svc.arg);
    service(0, 10, 19);
    service(BLE_HS_EDONE, 0, 0);
    drain();
}

static void discover_generic_descriptors(void)
{
    characteristic(0xffa1, BLE_GATT_CHR_PROP_WRITE, 11, 12);
    characteristic(0xffa2, BLE_GATT_CHR_PROP_NOTIFY, 13, 14);
    characteristic(0xffe3, BLE_GATT_CHR_PROP_NOTIFY, 17, 18);
    assert(chr.fn(link, &(struct ble_gatt_error){BLE_HS_EDONE, 0}, NULL, chr.arg) == 0);
    drain();
}

static void subscribe_generic(void)
{
    discover_generic_descriptors();
    subscribe();
}

static void generic_config(void)
{
    gatt_tunnel_config_t config = generic_profile;
    raw_binding = 123;
    assert(gatt_tunnel_validate(&config));
    strcpy(config.rx, "0000ffa1-0000-1000-8000-00805f9b34fb");
    assert(gatt_tunnel_validate(&config)); /* A characteristic may implement both roles. */
    strcpy(config.rx, "gg01");
    assert(!gatt_tunnel_validate(&config));
    strcpy(config.rx, "0000ffa2-0000-1000-8000-00805f9b34fb");
    assert(gatt_tunnel_validate(&config));
    config.port = 80;
    assert(!gatt_tunnel_validate(&config));
    assert(gatt_tunnel_start(&config, 123) == -EINVAL);
    assert(!gatt_tunnel_port(0, 123));
    config.port = 4324;
    connect_generic(&config);
    characteristic(0xffa1, BLE_GATT_CHR_PROP_WRITE_NO_RSP, 11, 12);
    drain();
    assert(!dsc.fn && !dx32_bridge_ready() && !gatt_tunnel_port(dx32_bridge_session(), 123));
    disconnect_peer();
    connect_generic(&config);
    subscribe_generic();
    assert(!gatt_tunnel_port(dx32_bridge_session(), 123));
    ack(0);
    uintptr_t epoch = dx32_bridge_session();
    assert(epoch && gatt_tunnel_port(epoch, 123) == 4324 && !gatt_tunnel_port(epoch, 124));
    uint8_t tx[256], rx[256];
    for (size_t i = 0; i < sizeof(tx); ++i) tx[i] = (uint8_t)i;
    auto_respond = true;
    output_len = 0;
    for (size_t sent = 0; sent < sizeof(tx);) {
        notify(gap.fn, gap.arg, 14, false, tx + sent, 1);
        const int n = dx32_bridge_write(tx + sent, sizeof(tx) - sent, 10);
        assert(n == (sent < 244 ? 61 : 12));
        assert(dx32_bridge_read(rx + sent, 1, 0) == 1 && rx[sent] == tx[sent]);
        sent += n;
    }
    assert(output_len == sizeof(tx) && !memcmp(output, tx, sizeof(tx)));
    auto_respond = false;
    for (unsigned i = 0; i < 33; ++i) notify(gap.fn, gap.arg, 14, false, tx, 61);
    assert(gatt_tunnel_port(epoch, 123) == 4324);
    notify(gap.fn, gap.arg, 14, false, tx, 61);
    drain();
    assert(!gatt_tunnel_port(epoch, 123) && dx32_bridge_read_for(epoch, rx, sizeof(rx), 0) == -ENOTCONN);
    disconnect_peer();
    generic = false;
}

static void managed_upload_rechecks_binding_at_claim(void)
{
    raw_binding = 201;
    connect_generic(&generic_profile);
    subscribe_generic();
    ack(0);
    const uintptr_t retired = dx32_bridge_session();
    const uint8_t stale = 0x91, fresh = 0x27;
    const unsigned writes = write_count, closes = terminates;
    assert(retired && gatt_tunnel_tx_submit(retired, &stale, 1, 10) == 1);
    raw_binding = 0; /* Withdraw after queueing, before the host sees the mailbox. */
    drain();
    assert(write_count == writes && !wr.fn && "revoked binding reached ATT");
    assert(!dx32_bridge_session() && gatt_tunnel_tx_poll(retired) == -ENOTCONN);
    assert(terminates == closes + 1);
    disconnect_peer();

    raw_binding = 202;
    connect_generic(&generic_profile);
    subscribe_generic();
    ack(0);
    const uintptr_t next = dx32_bridge_session();
    assert(next && next != retired && gatt_tunnel_tx_submit(retired, &stale, 1, 10) == -ENOTCONN);
    output_len = 0;
    assert(gatt_tunnel_tx_submit(next, &fresh, 1, 10) == 1);
    drain();
    assert(write_count == writes + 1 && output_len == 1 && output[0] == fresh);
    ack(0);
    assert(gatt_tunnel_tx_poll(next) == 1);

    assert(gatt_tunnel_tx_submit(next, &stale, 1, 10) == 1);
    renew_during_auth = 203; /* Replace the binding during the final BLE security lookup. */
    drain();
    assert(write_count == writes + 1 && !wr.fn && "nonmatching generation reached ATT");
    assert(gatt_tunnel_tx_poll(next) == -ENOTCONN && terminates == closes + 2);
    disconnect_peer();

    connect_generic(&generic_profile);
    subscribe_generic();
    ack(0);
    const uintptr_t in_flight = dx32_bridge_session();
    assert(in_flight && gatt_tunnel_tx_submit(in_flight, &fresh, 1, 10) == 1);
    drain();
    assert(write_count == writes + 2 && wr.fn && wr.handle == 12);
    raw_binding = 0; /* The claimed Write Request cannot be recalled; discard its late ACK. */
    ack(0);
    assert(write_count == writes + 2 && gatt_tunnel_tx_poll(in_flight) == -ENOTCONN);
    assert(terminates == closes + 3);
    disconnect_peer();
    generic = false;
}

static void managed_binding_loss_retires_pending_callbacks(void)
{
    raw_binding = 301;
    begin_generic(&generic_profile);
    unsigned pairs = injected, closes = terminates;
    raw_binding = 0;
    display_generic_passkey();
    drain();
    assert(injected == pairs && terminates == ++closes);
    disconnect_peer();

    raw_binding = 302;
    begin_generic(&generic_profile);
    display_generic_passkey();
    assert(injected == ++pairs);
    raw_binding = 303;
    uint32_t passkey;
    assert(!dx32_bridge_take_passkey(&passkey));
    security = (struct ble_gap_sec_state){1, 1, 16};
    encryption_event(0);
    assert(!svc.fn && terminates == ++closes);
    disconnect_peer();

    connect_generic(&generic_profile);
    discover_generic_descriptors();
    descriptor(0, 15);
    descriptor(BLE_HS_EDONE, 0);
    renew_during_auth = 304;
    drain();
    assert(!wr.fn && terminates == ++closes && "revoked binding submitted CCCD");
    disconnect_peer();

    connect_generic(&generic_profile);
    subscribe_generic();
    const uint8_t stale = 0x4a;
    notify(gap.fn, gap.arg, 14, false, &stale, 1); /* Buffered before the CCCD response. */
    raw_binding = 305;
    ack(0);
    assert(!dx32_bridge_session() && terminates == ++closes);
    disconnect_peer();

    connect_generic(&generic_profile);
    subscribe_generic();
    ack(0);
    uint8_t data;
    const uintptr_t epoch = dx32_bridge_session();
    assert(epoch && dx32_bridge_read_for(epoch, &data, 1, 0) == 0);
    notify(gap.fn, gap.arg, 14, false, &stale, 1);
    raw_binding = 0;
    data = 0;
    assert(dx32_bridge_read_for(epoch, &data, 1, 0) == -ENOTCONN && !data);
    assert(!dx32_bridge_session());
    drain();
    assert(terminates == ++closes);
    disconnect_peer();

    raw_binding = 306;
    connect_generic(&generic_profile);
    subscribe_generic();
    ack(0);
    raw_binding = 0;
    notify(gap.fn, gap.arg, 14, false, &stale, 1);
    drain();
    assert(terminates == ++closes);
    assert(!dx32_bridge_ready() && dx32_bridge_read(&data, 1, 0) == -ENOTCONN);
    disconnect_peer();
    generic = false;
}

int main(int argc, char **argv)
{
    address_lease_cancel();
    stop_recovers_termination_failure();
    wrong_address_and_secure_default();
    revoke_before_att_cutoff();
    unique_characteristics_and_descriptor_bounds();
    bytes_writes_and_connection_epochs();
    puts("DX32 address, security, discovery, byte stream, pacing, teardown and epoch contract passed");
    generic_config();
    puts("Custom GATT UUID, authenticated admission, MTU and port contract passed");
    managed_upload_rechecks_binding_at_claim();
    puts("Managed GATT upload revocation at ATT claim and fresh epoch contract passed");
    managed_binding_loss_retires_pending_callbacks();
    puts("Managed GATT pairing, subscription and notifications cannot revive a revoked binding");
    if (argc > 1) replay_msh(argc - 1, argv + 1);
    return 0;
}
