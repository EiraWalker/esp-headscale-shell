/* SPDX-License-Identifier: Apache-2.0 */
/* Narrow host fixture for registered BLE callbacks, not an SDK substitute. */
#ifndef BLE_FAKE_SDK_H
#define BLE_FAKE_SDK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define CONFIG_BT_NIMBLE_MAX_CONNECTIONS 1
#define CONFIG_BT_NIMBLE_ATT_MAX_PREP_ENTRIES 0
#define portMUX_INITIALIZER_UNLOCKED 0
#define portMAX_DELAY UINT32_MAX
#define pdTRUE 1
#define pdPASS 1
#define portENTER_CRITICAL(p) ((void)(p))
#define portEXIT_CRITICAL(p) ((void)(p))
typedef int portMUX_TYPE;
typedef void *TaskHandle_t;
int xTaskCreate(void (*task)(void *), const char *, unsigned, void *, int, TaskHandle_t *);
void xTaskNotifyGive(TaskHandle_t task);
uint32_t ulTaskNotifyTake(int clear, uint32_t wait);

int64_t esp_timer_get_time(void);
uint32_t esp_random(void);
struct ble_npl_event { void (*cb)(struct ble_npl_event *); bool queued; };
struct ble_npl_eventq { int unused; };
struct ble_npl_callout { struct ble_npl_event ev; int64_t due; };
void ble_npl_event_init(struct ble_npl_event *, void (*)(struct ble_npl_event *), void *);
void ble_npl_event_deinit(struct ble_npl_event *);
void ble_npl_eventq_put(struct ble_npl_eventq *, struct ble_npl_event *);
int ble_npl_callout_init(struct ble_npl_callout *, struct ble_npl_eventq *,
                         void (*)(struct ble_npl_event *), void *);
void ble_npl_callout_deinit(struct ble_npl_callout *);
int ble_npl_callout_reset(struct ble_npl_callout *, uint32_t);
void ble_npl_callout_stop(struct ble_npl_callout *);
uint32_t ble_npl_time_ms_to_ticks32(uint32_t);
struct ble_npl_eventq *nimble_port_get_dflt_eventq(void);
int nimble_port_init(void);
int nimble_port_deinit(void);
void nimble_port_run(void);
void nimble_port_freertos_init(void (*)(void *));
void nimble_port_freertos_deinit(void);

#define BLE_HS_CONN_HANDLE_NONE UINT16_MAX
#define BLE_HS_EALREADY 2
#define BLE_HS_EDONE 14
#define BLE_ERR_REM_USER_CONN_TERM 0x13
#define BLE_ATT_ERR_READ_NOT_PERMITTED 0x02
#define BLE_ATT_ERR_INVALID_OFFSET 0x07
#define BLE_ATT_ERR_INSUFFICIENT_AUTHOR 0x08
#define BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN 0x0d
#define BLE_ATT_ERR_INSUFFICIENT_RES 0x11
#define BLE_ATT_ERR_VALUE_NOT_ALLOWED 0x13
#define BLE_GATT_ACCESS_OP_WRITE_CHR 1
#define BLE_GATT_CHR_F_WRITE_NO_RSP 0x04
#define BLE_GATT_CHR_F_WRITE 0x08
#define BLE_GATT_CHR_F_NOTIFY 0x10
#define BLE_GATT_CHR_F_INDICATE 0x20
#define BLE_GATT_CHR_F_WRITE_ENC 0x1000
#define BLE_GATT_CHR_F_WRITE_AUTHEN 0x2000
#define BLE_GATT_CHR_F_NOTIFY_INDICATE_ENC 0x8000
#define BLE_GATT_CHR_F_NOTIFY_INDICATE_AUTHEN 0x10000
#define BLE_GATT_CHR_F_NOTIFY_INDICATE_AUTHOR 0x20000
#define BLE_GATT_SVC_TYPE_PRIMARY 1
#define BLE_SM_IO_CAP_DISP_ONLY 0
#define BLE_SM_PAIR_KEY_DIST_ENC 1
#define BLE_SM_PAIR_KEY_DIST_ID 2
#define BLE_SM_IOACT_DISP 3
#define BLE_GAP_AUTHORIZE_ACCEPT 1
#define BLE_GAP_AUTHORIZE_REJECT 2
#define BLE_GAP_REPEAT_PAIRING_IGNORE 2
#define BLE_GAP_SUBSCRIBE_REASON_WRITE 1
#define BLE_GAP_CONN_MODE_UND 2
#define BLE_GAP_DISC_MODE_GEN 2
#define BLE_HS_ADV_F_DISC_GEN 2
#define BLE_HS_ADV_F_BREDR_UNSUP 4

typedef struct {uint8_t type;} ble_uuid_t;
typedef struct {ble_uuid_t u; uint8_t value[16];} ble_uuid128_t;
typedef struct {ble_uuid_t u; uint16_t value;} ble_uuid16_t;
#define BLE_UUID128_INIT(...) {.u = {128}, .value = {__VA_ARGS__}}
#define BLE_UUID16_INIT(x) {.u = {16}, .value = (x)}
struct os_mbuf { uint8_t *bytes; size_t len; };
#define OS_MBUF_PKTLEN(om) ((om)->len)
int os_mbuf_copydata(const struct os_mbuf *, int, int, void *);
struct os_mbuf *ble_hs_mbuf_from_flat(const void *, uint16_t);
struct ble_gatt_access_ctxt { uint8_t op; struct os_mbuf *om; uint16_t offset; };
struct ble_gatt_chr_def {
    const ble_uuid_t *uuid;
    int (*access_cb)(uint16_t, uint16_t, struct ble_gatt_access_ctxt *, void *);
    void *arg;
    uint16_t *val_handle;
    uint32_t flags;
    uint8_t min_key_size;
};
struct ble_gatt_svc_def { uint8_t type; const ble_uuid_t *uuid; const struct ble_gatt_chr_def *characteristics; };
int ble_gatts_count_cfg(const struct ble_gatt_svc_def *);
int ble_gatts_add_svcs(const struct ble_gatt_svc_def *);
int ble_gatts_find_dsc(const ble_uuid_t *, const ble_uuid_t *, const ble_uuid_t *, uint16_t *);
int ble_gatts_indicate_custom(uint16_t, uint16_t, struct os_mbuf *);
void ble_svc_gap_init(void);
void ble_svc_gatt_init(void);
int ble_svc_gap_device_name_set(const char *);

struct ble_hs_cfg {
    void (*reset_cb)(int);
    void (*sync_cb)(void);
    uint8_t sm_io_cap, sm_bonding, sm_mitm, sm_sc, sm_sc_only, sm_sec_lvl;
    uint8_t sm_our_key_dist, sm_their_key_dist;
};
extern struct ble_hs_cfg ble_hs_cfg;
struct ble_gap_sec_state { unsigned encrypted:1, authenticated:1, bonded:1, key_size:5; };
struct ble_gap_conn_desc { uint16_t conn_handle; struct ble_gap_sec_state sec_state; };
struct ble_gap_event {
    int type;
    union {
        struct { int status; uint16_t conn_handle; } connect, term_failure, enc_change;
        struct { struct ble_gap_conn_desc conn; } disconnect;
        struct { uint16_t conn_handle; } repeat_pairing;
        struct { uint16_t conn_handle; struct { uint8_t action; } params; } passkey;
        struct { uint16_t conn_handle, attr_handle; int is_read, out_response; } authorize;
        struct { uint16_t conn_handle, attr_handle; uint8_t reason, cur_indicate; } subscribe;
        struct { uint16_t conn_handle, attr_handle; unsigned indication; int status; } notify_tx;
    };
};
enum {
    BLE_GAP_EVENT_CONNECT, BLE_GAP_EVENT_DISCONNECT, BLE_GAP_EVENT_ADV_COMPLETE,
    BLE_GAP_EVENT_TERM_FAILURE, BLE_GAP_EVENT_REPEAT_PAIRING, BLE_GAP_EVENT_PASSKEY_ACTION,
    BLE_GAP_EVENT_ENC_CHANGE, BLE_GAP_EVENT_AUTHORIZE, BLE_GAP_EVENT_SUBSCRIBE, BLE_GAP_EVENT_NOTIFY_TX,
};
struct ble_sm_io { uint8_t action; uint32_t passkey; };
struct ble_hs_adv_fields {
    uint8_t flags, num_uuids128, uuids128_is_complete, name_len, name_is_complete;
    const ble_uuid128_t *uuids128;
    const uint8_t *name;
};
struct ble_gap_adv_params { uint8_t conn_mode, disc_mode; };
int ble_gap_adv_set_fields(const struct ble_hs_adv_fields *);
int ble_gap_adv_rsp_set_fields(const struct ble_hs_adv_fields *);
int ble_gap_adv_start(uint8_t, const void *, int32_t, const struct ble_gap_adv_params *,
                      int (*)(struct ble_gap_event *, void *), void *);
int ble_gap_adv_active(void);
int ble_gap_adv_stop(void);
int ble_gap_terminate(uint16_t, uint8_t);
int ble_gap_security_initiate(uint16_t);
int ble_gap_conn_find(uint16_t, struct ble_gap_conn_desc *);
int ble_sm_inject_io(uint16_t, struct ble_sm_io *);
int ble_hs_util_ensure_addr(int);
int ble_hs_id_infer_auto(int, uint8_t *);
int ble_hs_id_copy_addr(uint8_t, uint8_t *, int *);
int ble_store_clear(void);

#endif /* BLE_FAKE_SDK_H */