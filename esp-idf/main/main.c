/* SPDX-License-Identifier: Apache-2.0 */
#include "board_context.h"
#include "board_network.h"
#include "ble_console.h"
#include "dx32_bridge.h"
#include "gatt_tunnel.h"
#include "gatt_tunnel_control.h"
#include "provision.h"
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include "driver/usb_serial_jtag.h"
#include "driver/usb_serial_jtag_vfs.h"
#include "esp_log.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"

static const char *TAG = "board";
board_console_shared_t board_shared;
static board_console_t usb;
static SemaphoreHandle_t output_lock;
static board_admin_session_t usb_admin;
enum admin_frame { FRAME_WIFI, FRAME_TAILNET, FRAME_MSH };

static void lock(void *lock) { (void)xSemaphoreTake(lock,portMAX_DELAY); }
static void unlock(void *lock) { (void)xSemaphoreGive(lock); }

static bool usb_write(void *ctx, const uint8_t *data, size_t n)
{
    (void)ctx;
    if (!output_lock || xSemaphoreTake(output_lock,pdMS_TO_TICKS(100)) != pdTRUE) return false;
    bool ok = usb_serial_jtag_write_bytes(data,n,pdMS_TO_TICKS(100)) == (int)n;
    xSemaphoreGive(output_lock);
    return ok;
}

void board_usb_notice(const char *message)
{
    (void)usb_write(NULL,(const uint8_t *)message,strlen(message));
}

static void read_status(void *ctx, board_console_status_t *status)
{
    (void)ctx;
    uint32_t ip = board_sta_address();
    status->uptime_ms = esp_timer_get_time()/1000;
    status->provisioned = board_wifi_provisioned();
    (void)snprintf(status->ipv4,sizeof(status->ipv4),"%u.%u.%u.%u",
        (unsigned)(ip>>24),(unsigned)((ip>>16)&255),(unsigned)((ip>>8)&255),(unsigned)(ip&255));
}

static const char *version(void *ctx)
{
    (void)ctx;
    static char version[80];
    /* Called during startup before other consoles can access the buffer. */
    if (!version[0]) (void)snprintf(version,sizeof(version),"BOARD esp32s3 ESP-IDF %s",esp_get_idf_version());
    return version;
}

static bool begin_frame(board_admin_session_t *session, board_console_t *c, const char *message)
{
    board_secret_clear(&session->frame, sizeof(session->frame));
    session->frame.deadline = esp_timer_get_time() + 30000000;
    return board_console_write(c,message);
}

static bool wifi_begin(void *ctx, board_console_t *c)
{
    if (board_wifi_provisioned()) {
        (void)board_console_write(c,"PROVISION already accepted; restart before another\r\n");
        return false;
    }
    return begin_frame(ctx,c,"PROVISION READY\r\n");
}

static bool tailnet_begin(void *ctx, board_console_t *c)
{
    return begin_frame(ctx,c,"TAILNET READY\r\n");
}

static bool submit_frame(const char *hex, size_t used, enum admin_frame mode, unsigned flags)
{
    if (mode == FRAME_WIFI) return board_submit_wifi_frame(hex,used) == 0;
    if (mode == FRAME_TAILNET) return board_submit_tail_frame(hex,used) == 0;
    struct board_msh_provision p;
    return board_decode_msh(hex,used,&p) && (!p.allow_unsecured || (flags & BOARD_CONSOLE_PHYSICAL_USB)) &&
        ble_console_radio_idle() &&
        dx32_bridge_start(p.address,p.random_address,p.allow_unsecured) == 0;
}

static bool feed_frame(board_admin_session_t *session, board_console_t *c, uint8_t byte, enum admin_frame mode)
{
    bool cancelled = byte == 3 || esp_timer_get_time() > session->frame.deadline;
    if (cancelled || byte=='\r' || byte=='\n') {
        /* Ignore a leftover CRLF partner before the first hex character. */
        if (!cancelled && !session->frame.used && !session->frame.overflow) return false;
        bool ok = !cancelled && !session->frame.overflow &&
            submit_frame(session->frame.hex,session->frame.used,mode,c->flags);
        board_secret_clear(&session->frame, sizeof(session->frame));
        const char *reply = mode == FRAME_WIFI ? (ok ? "PROVISION accepted; credentials volatile\r\n" : "PROVISION rejected\r\n") :
            mode == FRAME_TAILNET ? (ok ? "TAILNET accepted; credentials volatile\r\n" : "TAILNET rejected\r\n") :
                                  (ok ? "MSH accepted; waiting for BLE\r\n" : "MSH rejected\r\n");
        (void)board_console_write(c,reply);
        return true;
    }
    if (session->frame.used < sizeof(session->frame.hex)) session->frame.hex[session->frame.used++] = (char)byte;
    else session->frame.overflow = true;
    return false;
}

static bool wifi_input(void *ctx, board_console_t *c, uint8_t byte)
{
    return feed_frame(ctx,c,byte,FRAME_WIFI);
}

static bool tailnet_input(void *ctx, board_console_t *c, uint8_t byte)
{
    return feed_frame(ctx,c,byte,FRAME_TAILNET);
}

static bool msh_begin(void *ctx, board_console_t *c)
{
    return begin_frame(ctx,c,"MSH READY\r\n");
}

static bool msh_input(void *ctx, board_console_t *c, uint8_t byte)
{
    return feed_frame(ctx,c,byte,FRAME_MSH);
}

static void arm(void *ctx, board_console_t *c)
{
    (void)ctx;
    if (dx32_bridge_active() || ble_console_arm() != 0) {
        (void)board_console_write(c,"BLE unavailable or already active\r\n");
    }
}

static int network_command(void *ctx, const board_net_request_t *request,
                           board_net_line_fn emit, void *emit_ctx)
{
    board_admin_session_t *session = ctx;
    if (!session) return -EPERM;
    if (request->command == BOARD_NET_WIFI_SCAN) {
        if (session->scan_ticket) return -EBUSY;
        return board_network_scan_request(&session->scan_ticket);
    }
    return board_network_command(request,emit,emit_ctx);
}

void board_admin_ack(board_admin_session_t *session)
{
    if (session->scan_ticket) board_network_scan_acknowledged(session->scan_ticket);
}

struct scan_output { board_console_t *console; bool started; };

static void scan_line(void *ctx, const char *line)
{
    struct scan_output *out = ctx;
    if (!out->started) (void)board_console_write(out->console, "\r\n");
    out->started = true;
    (void)board_console_write(out->console, line);
    (void)board_console_write(out->console, "\r\n");
}

bool board_admin_poll(board_admin_session_t *session, board_console_t *console)
{
    if (!board_console_poll(console)) return false;
    if (!session->scan_ticket || console->capture_input || console->discard_capture_tail || console->len) return true;
    struct scan_output out = {.console = console};
    if (!board_network_scan_report(session->scan_ticket, scan_line, &out)) return true;
    session->scan_ticket = 0;
    return !out.started || board_console_prompt(console);
}

const board_console_hooks_t board_hooks = {
    .read_status = read_status, .version = version,
    .provision_begin = wifi_begin, .provision_input = wifi_input,
    .tailnet_begin = tailnet_begin, .tailnet_input = tailnet_input,
    .msh_begin = msh_begin, .msh_input = msh_input,
    .ble_arm = arm,
    .gatt_command = board_gatt_control_command,
    .network_command = network_command,
};

void app_main(void)
{
    const usb_serial_jtag_driver_config_t config = {.tx_buffer_size=1024,.rx_buffer_size=1024};
    SemaphoreHandle_t shared_lock = xSemaphoreCreateMutex();
    output_lock = xSemaphoreCreateMutex();
    if (!shared_lock || !output_lock || usb_serial_jtag_driver_install(&config) != ESP_OK) {
        ESP_LOGE(TAG,"cannot start USB console");
        return;
    }
#if CONFIG_ESP_CONSOLE_USB_SERIAL_JTAG
    /* Keep stdio logs and shell replies in the same TX ring. The default
     * polling VFS writes straight to the FIFO and can split a queued reply. */
    usb_serial_jtag_vfs_use_driver();
#endif
    (void)version(NULL);
    board_console_shared_init(&board_shared,lock,unlock,shared_lock);
    board_console_init(&usb,usb_write,NULL,BOARD_CONSOLE_PHYSICAL_USB,&board_shared,&board_hooks,&usb_admin);
    if (board_network_start()!=ESP_OK) ESP_LOGE(TAG,"network unavailable; USB shell remains active");
    ble_console_init();
    board_gatt_control_init();
    (void)board_console_prompt(&usb);
    for (;;) {
        board_gatt_control_poll();
        uint32_t passkey;
        if (dx32_bridge_take_passkey(&passkey)) {
            char notice[48];
            const char *label = gatt_tunnel_active() ? "GATT" : "DX32";
            (void)snprintf(notice,sizeof(notice),"\r\n%s BLE passkey %06lu\r\n",label,(unsigned long)passkey);
            board_usb_notice(notice);
            board_secret_clear(notice,sizeof(notice));
        }
        uint8_t bytes[64];
        int n = usb_serial_jtag_read_bytes(bytes,sizeof(bytes),pdMS_TO_TICKS(200));
        const bool read_ok = n <= 0 || board_console_feed(&usb,bytes,n);
        if (read_ok && n > 0) board_admin_ack(&usb_admin);
        if (!read_ok || !board_admin_poll(&usb_admin, &usb)) {
            const bool discard = usb.capture_input || usb.discard_capture_tail;
            board_secret_clear(&usb_admin, sizeof(usb_admin));
            board_secret_clear(&usb, sizeof(usb));
            board_console_init(&usb,usb_write,NULL,BOARD_CONSOLE_PHYSICAL_USB,&board_shared,&board_hooks,&usb_admin);
            usb.discard_capture_tail = discard;
            if (!discard) (void)board_console_prompt(&usb);
        }
        board_secret_clear(bytes,sizeof(bytes));
    }
}
