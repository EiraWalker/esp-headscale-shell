/* SPDX-License-Identifier: Apache-2.0 */
#ifndef DX32_FAKE_SDK_H
#define DX32_FAKE_SDK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define CONFIG_BT_NIMBLE_MAX_CONNECTIONS 1
#define CONFIG_BT_NIMBLE_SM_SC 1
#define portMUX_INITIALIZER_UNLOCKED 0
#define portENTER_CRITICAL(p) ((void)(p))
#define portEXIT_CRITICAL(p) ((void)(p))
typedef int portMUX_TYPE;
void vTaskDelay(unsigned ticks);
uint32_t esp_random(void);
int64_t esp_timer_get_time(void);

struct ble_npl_event { void (*cb)(struct ble_npl_event *); bool queued; };
struct ble_npl_eventq { int unused; };
struct ble_npl_callout { struct ble_npl_event ev; int64_t due; };
void ble_npl_event_init(struct ble_npl_event *, void (*)(struct ble_npl_event *), void *);
void ble_npl_eventq_put(struct ble_npl_eventq *, struct ble_npl_event *);
int ble_npl_callout_init(struct ble_npl_callout *, struct ble_npl_eventq *,
                          void (*)(struct ble_npl_event *), void *);
int ble_npl_callout_reset(struct ble_npl_callout *, uint32_t);
void ble_npl_callout_stop(struct ble_npl_callout *);
uint32_t ble_npl_time_ms_to_ticks32(uint32_t);
struct ble_npl_eventq *nimble_port_get_dflt_eventq(void);

#define BLE_HS_CONN_HANDLE_NONE UINT16_MAX
#define BLE_HS_EALREADY 2
#define BLE_HS_ENOTCONN 7
#define BLE_HS_ECONTROLLER 12
#define BLE_HS_EDONE 14
#define BLE_ERR_REM_USER_CONN_TERM 0x13
#define BLE_ADDR_PUBLIC 0
#define BLE_ADDR_RANDOM 1
#define BLE_GATT_CHR_PROP_WRITE_NO_RSP 0x04
#define BLE_GATT_CHR_PROP_WRITE 0x08
#define BLE_GATT_CHR_PROP_NOTIFY 0x10
#define BLE_GAP_REPEAT_PAIRING_IGNORE 2
#define BLE_GAP_AUTHORIZE_REJECT 2
#define BLE_SM_IOACT_DISP 3

typedef struct { uint8_t type, val[6]; } ble_addr_t;
typedef struct { uint8_t type; } ble_uuid_t;
typedef struct { ble_uuid_t u; uint16_t value; } ble_uuid16_t;
#define BLE_UUID_TYPE_16 16
#define BLE_UUID_TYPE_128 128
typedef struct { ble_uuid_t u; uint8_t value[16]; } ble_uuid128_t;
typedef union { ble_uuid_t u; ble_uuid16_t u16; ble_uuid128_t u128; } ble_uuid_any_t;
#define BLE_UUID16_INIT(x) {.u = {16}, .value = (x)}
int ble_uuid_cmp(const ble_uuid_t *, const ble_uuid_t *);
struct os_mbuf { const uint8_t *bytes; size_t len; };
#define OS_MBUF_PKTLEN(om) ((om)->len)
int os_mbuf_copydata(const struct os_mbuf *, int, int, void *);

struct ble_hs_cfg { unsigned sm_sc, sm_sc_only, sm_mitm; };
extern struct ble_hs_cfg ble_hs_cfg;
struct ble_gap_sec_state { unsigned encrypted, authenticated, key_size; };
struct ble_gap_disc_params { unsigned passive, filter_duplicates; };
struct ble_gap_conn_desc {
    uint16_t conn_handle;
    ble_addr_t peer_ota_addr;
    struct ble_gap_sec_state sec_state;
};
struct ble_gap_event {
    int type;
    union {
        struct { ble_addr_t addr; int8_t rssi; } disc;
        struct { int reason; } disc_complete;
        struct { int status; uint16_t conn_handle; } connect, term_failure, enc_change;
        struct { struct ble_gap_conn_desc conn; } disconnect;
        struct { uint16_t conn_handle; } repeat_pairing;
        struct { uint16_t conn_handle; struct { uint8_t action; } params; } passkey;
        struct { uint16_t conn_handle, attr_handle; unsigned indication; struct os_mbuf *om; } notify_rx;
        struct { int out_response; } authorize;
    };
};
enum {
    BLE_GAP_EVENT_CONNECT, BLE_GAP_EVENT_DISCONNECT, BLE_GAP_EVENT_TERM_FAILURE,
    BLE_GAP_EVENT_REPEAT_PAIRING, BLE_GAP_EVENT_PASSKEY_ACTION, BLE_GAP_EVENT_ENC_CHANGE,
    BLE_GAP_EVENT_NOTIFY_RX, BLE_GAP_EVENT_AUTHORIZE, BLE_GAP_EVENT_DISC, BLE_GAP_EVENT_DISC_COMPLETE,
};
typedef int ble_gap_event_fn(struct ble_gap_event *, void *);
struct ble_gap_conn_params;
struct ble_sm_io { uint8_t action; uint32_t passkey; };
int ble_hs_synced(void);
void ble_hs_sched_reset(int);
int ble_hs_id_infer_auto(int, uint8_t *);
int ble_gap_connect(uint8_t, const ble_addr_t *, int32_t, const struct ble_gap_conn_params *,
                    ble_gap_event_fn *, void *);
int ble_gap_conn_cancel(void);
int ble_gap_conn_find(uint16_t, struct ble_gap_conn_desc *);
int ble_gap_terminate(uint16_t, uint8_t);
int ble_gap_security_initiate(uint16_t);
int ble_gap_disc(uint8_t, int32_t, const struct ble_gap_disc_params *, ble_gap_event_fn *, void *);
int ble_gap_disc_active(void);
int ble_gap_disc_cancel(void);
int ble_sm_inject_io(uint16_t, struct ble_sm_io *);
int ble_store_clear(void);

struct ble_gatt_error { int status; uint16_t att_handle; };
struct ble_gatt_svc { uint16_t start_handle, end_handle; ble_uuid_any_t uuid; };
struct ble_gatt_chr { uint16_t def_handle, val_handle; uint8_t properties; ble_uuid_any_t uuid; };
struct ble_gatt_dsc { uint16_t handle; ble_uuid_any_t uuid; };
struct ble_gatt_attr { uint16_t handle; struct os_mbuf *om; };
typedef int ble_gatt_disc_svc_fn(uint16_t, const struct ble_gatt_error *,
                                const struct ble_gatt_svc *, void *);
typedef int ble_gatt_chr_fn(uint16_t, const struct ble_gatt_error *, const struct ble_gatt_chr *, void *);
typedef int ble_gatt_dsc_fn(uint16_t, const struct ble_gatt_error *, uint16_t,
                           const struct ble_gatt_dsc *, void *);
typedef int ble_gatt_attr_fn(uint16_t, const struct ble_gatt_error *, struct ble_gatt_attr *, void *);
typedef int ble_gatt_mtu_fn(uint16_t, const struct ble_gatt_error *, uint16_t, void *);
int ble_gattc_exchange_mtu(uint16_t, ble_gatt_mtu_fn *, void *);
uint16_t ble_att_mtu(uint16_t);
int ble_gattc_disc_all_svcs(uint16_t, ble_gatt_disc_svc_fn *, void *);
int ble_gattc_disc_svc_by_uuid(uint16_t, const ble_uuid_t *, ble_gatt_disc_svc_fn *, void *);
int ble_gattc_disc_all_chrs(uint16_t, uint16_t, uint16_t, ble_gatt_chr_fn *, void *);
int ble_gattc_disc_all_dscs(uint16_t, uint16_t, uint16_t, ble_gatt_dsc_fn *, void *);
int ble_gattc_write_flat(uint16_t, uint16_t, const void *, uint16_t, ble_gatt_attr_fn *, void *);
int ble_gattc_write_no_rsp_flat(uint16_t, uint16_t, const void *, uint16_t);
int ble_gattc_read(uint16_t, uint16_t, ble_gatt_attr_fn *, void *);
#endif
