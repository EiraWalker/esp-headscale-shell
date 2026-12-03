/* SPDX-License-Identifier: Apache-2.0 */
/* The fake drives the actual registered GAP/GATT callbacks. See ble_contract.py. */
#include "ble_fake_sdk.h"
#include "ble_console.h"

#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

extern const struct ble_gatt_svc_def *fake_services;
extern struct ble_hs_cfg ble_hs_cfg;
extern uint16_t fake_tx_handle;
extern uint16_t fake_ccc_handle;
extern unsigned fake_advertisements, fake_disconnects, fake_passkeys, fake_forgets;
extern uint32_t fake_injected;
extern int64_t fake_now;
extern struct ble_gap_conn_desc fake_peer;
extern uint8_t fake_output[256];
extern size_t fake_output_len;
void fake_pump(void);
int fake_gap(struct ble_gap_event *event);
void fake_run_editor(bool confirm);

static int write_value(const struct ble_gatt_chr_def *chr, uint8_t *bytes, unsigned len)
{
    struct os_mbuf om = {.bytes = bytes, .len = len};
    struct ble_gatt_access_ctxt ctxt = {.op = BLE_GATT_ACCESS_OP_WRITE_CHR, .om = &om};
    return chr->access_cb(4, 0, &ctxt, chr->arg);
}

static void connect(void)
{
    struct ble_gap_event event = {.type = BLE_GAP_EVENT_CONNECT, .connect = {.conn_handle = 4}};
    assert(fake_gap(&event) == 0);
}

static void disconnect(void)
{
    struct ble_gap_event event = {.type = BLE_GAP_EVENT_DISCONNECT,
                                 .disconnect.conn.conn_handle = 4};
    assert(fake_gap(&event) == 0);
    fake_pump();
}

static void encryption_change(void)
{
    struct ble_gap_event event = {.type = BLE_GAP_EVENT_ENC_CHANGE, .enc_change.conn_handle = 4};
    assert(fake_gap(&event) == 0);
}

static void open_stream(const struct ble_gatt_chr_def *chr)
{
    assert(ble_console_arm() == 0);
    fake_pump();
    connect();
    struct ble_gap_event event = {.type=BLE_GAP_EVENT_PASSKEY_ACTION, .passkey={
                                  .conn_handle=4, .params.action=BLE_SM_IOACT_DISP}};
    assert(fake_gap(&event) == 0);
    encryption_change();
    event = (struct ble_gap_event){.type=BLE_GAP_EVENT_SUBSCRIBE, .subscribe={
                        .conn_handle=4, .attr_handle=fake_tx_handle,
                        .reason=BLE_GAP_SUBSCRIBE_REASON_WRITE, .cur_indicate=1}};
    assert(fake_gap(&event) == 0);
    uint8_t start[] = {1};
    assert(write_value(&chr[2], start, sizeof(start)) == 0);
}

int main(void)
{
    uint8_t bytes[21] = {1};
    ble_console_init();
    assert(ble_console_arm() == -EAGAIN);
    assert(!ble_console_radio_idle() && ble_console_radio_acquire() == -EAGAIN);
    ble_hs_cfg.sync_cb();
    assert(fake_advertisements == 0);
    assert(ble_hs_cfg.sm_sc && ble_hs_cfg.sm_sc_only && ble_hs_cfg.sm_mitm &&
           ble_hs_cfg.sm_bonding && ble_hs_cfg.sm_io_cap == BLE_SM_IO_CAP_DISP_ONLY);
    assert(ble_console_radio_idle() && ble_console_radio_acquire() == 0);
    assert(!ble_console_radio_idle() && ble_console_arm() == -EBUSY);
    assert(ble_console_radio_acquire() == -EBUSY);
    ble_console_radio_release();
    assert(ble_console_arm() == 0);
    assert(ble_console_arm() == -EBUSY);
    assert(!ble_console_radio_idle() && ble_console_radio_acquire() == -EBUSY);
    fake_pump();
    assert(fake_advertisements == 1);

    const ble_uuid128_t *service = (const ble_uuid128_t *)fake_services[0].uuid;
    const uint8_t wire_uuid[16] = {0xe9, 0x18, 0x2a, 0x45, 0x98, 0x14, 0x5c, 0xb5,
                                  0xa9, 0x43, 0x68, 0x9a, 0x01, 0x00, 0x7a, 0xf4};
    assert(memcmp(service->value, wire_uuid, sizeof(wire_uuid)) == 0);
    const struct ble_gatt_chr_def *chr = fake_services[0].characteristics;
    assert(((const ble_uuid128_t *)chr[0].uuid)->value[12] == 2);
    assert(((const ble_uuid128_t *)chr[1].uuid)->value[12] == 3);
    assert(((const ble_uuid128_t *)chr[2].uuid)->value[12] == 4);
    assert((chr[0].flags & (BLE_GATT_CHR_F_WRITE | BLE_GATT_CHR_F_WRITE_NO_RSP)) == BLE_GATT_CHR_F_WRITE);
    assert((chr[1].flags & (BLE_GATT_CHR_F_INDICATE | BLE_GATT_CHR_F_NOTIFY)) == BLE_GATT_CHR_F_INDICATE);
    assert((chr[2].flags & (BLE_GATT_CHR_F_WRITE | BLE_GATT_CHR_F_WRITE_NO_RSP)) == BLE_GATT_CHR_F_WRITE);

    connect();
    assert(write_value(&chr[2], bytes, 1) == BLE_ATT_ERR_INSUFFICIENT_AUTHOR);
    fake_peer.sec_state = (struct ble_gap_sec_state){.encrypted=1, .authenticated=1, .bonded=1, .key_size=16};
    encryption_change();  /* Cached keys alone: no fresh passkey display. */
    fake_pump();
    assert(fake_disconnects == 1);
    disconnect();

    assert(ble_console_arm() == 0);
    fake_pump();
    connect();
    struct ble_gap_event event = {.type=BLE_GAP_EVENT_PASSKEY_ACTION, .passkey={
                                  .conn_handle=4, .params.action=BLE_SM_IOACT_DISP}};
    assert(fake_gap(&event) == 0);
    assert(fake_passkeys == 0);  /* GAP is not the USB worker. */
    assert(fake_injected < 1000000);
    encryption_change();
    assert(write_value(&chr[0], bytes, 1) == BLE_ATT_ERR_INSUFFICIENT_AUTHOR);
    assert(write_value(&chr[2], bytes, 1) == 0xfd);  /* No CCC indication yet. */
    event = (struct ble_gap_event){.type=BLE_GAP_EVENT_AUTHORIZE, .authorize={
                        .conn_handle=4, .attr_handle=fake_ccc_handle}};
    assert(fake_gap(&event) == 0 && event.authorize.out_response == BLE_GAP_AUTHORIZE_ACCEPT);
    event = (struct ble_gap_event){.type=BLE_GAP_EVENT_SUBSCRIBE, .subscribe={
                        .conn_handle=4, .attr_handle=fake_tx_handle,
                        .reason=BLE_GAP_SUBSCRIBE_REASON_WRITE, .cur_indicate=1}};
    assert(fake_gap(&event) == 0);
    assert(write_value(&chr[2], bytes, 2) == BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN);
    bytes[0] = 2;
    assert(write_value(&chr[2], bytes, 1) == BLE_ATT_ERR_VALUE_NOT_ALLOWED);
    bytes[0] = 1;
    assert(write_value(&chr[2], bytes, 1) == 0);
    assert(write_value(&chr[2], bytes, 1) == BLE_ATT_ERR_INSUFFICIENT_AUTHOR);
    assert(write_value(&chr[0], bytes, 0) == BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN);
    assert(write_value(&chr[0], bytes, 21) == BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN);
    for (unsigned i = 0; i < 25; i++) {
        assert(write_value(&chr[0], bytes, 20) == 0);
    }
    assert(write_value(&chr[0], bytes, 20) == BLE_ATT_ERR_INSUFFICIENT_RES);
    fake_pump();
    assert(fake_disconnects == 2);
    disconnect();
    assert(fake_forgets >= 4);

    assert(ble_console_arm() == 0);
    fake_pump();
    connect();
    fake_now += 60001000;
    fake_pump();
    assert(fake_disconnects == 3);
    disconnect();

    open_stream(chr);
    uint8_t first[] = "board ping transport-";
    uint8_t second[] = "fixture\r";
    assert(write_value(&chr[0], first, sizeof(first)-2) == 0);
    assert(write_value(&chr[0], first+sizeof(first)-2, 1) == 0);
    assert(write_value(&chr[0], second, sizeof(second)-1) == 0);
    fake_run_editor(true);
    const char expected[] = "esp-idf> board ping transport-fixture\r\nPONG transport-fixture\r\nesp-idf> ";
    assert(fake_output_len == sizeof(expected)-1 && memcmp(fake_output, expected, fake_output_len) == 0);
    assert(fake_passkeys == 1 && fake_disconnects == 3 && ble_console_radio_idle());

    open_stream(chr);
    fake_run_editor(false);
    const char prompt[] = "esp-idf> ";
    assert(fake_output_len == sizeof(prompt)-1 && memcmp(fake_output, prompt, fake_output_len) == 0);
    assert(fake_passkeys == 2 && fake_disconnects == 4 && ble_console_radio_idle());
    puts("BLE contract: radio lease, SC/MITM, fresh USB passkey, CCC/START, bounded exact stream, timeout/rearm");
}
