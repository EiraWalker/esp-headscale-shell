/* SPDX-License-Identifier: Apache-2.0 */
#include "board_context.h"
#include "board_network.h"
#include "ble_console.h"
#include "dx32_bridge.h"
#include "provision.h"
#include <stdio.h>
#include <string.h>
#include "driver/usb_serial_jtag.h"
#include "esp_log.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"

static const char *TAG = "board";
board_console_shared_t board_shared;
static board_console_t usb;
static SemaphoreHandle_t output_lock;
static struct {
    char hex[2*TAIL_FRAME_BYTES];
    size_t used;
    int64_t deadline;
    bool overflow;
} capture;
enum usb_frame { USB_WIFI, USB_TAILNET, USB_MSH };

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

static bool begin_frame(board_console_t *c, const char *message)
{
    board_secret_clear(&capture,sizeof(capture));
    capture.deadline = esp_timer_get_time() + 30000000;
    return board_console_write(c,message);
}

static bool wifi_begin(void *ctx, board_console_t *c)
{
    (void)ctx;
    if (board_wifi_provisioned()) {
        (void)board_console_write(c,"PROVISION already accepted; restart before another\r\n");
        return false;
    }
    return begin_frame(c,"PROVISION READY\r\n");
}

static bool tailnet_begin(void *ctx, board_console_t *c)
{
    (void)ctx;
    return begin_frame(c,"TAILNET READY\r\n");
}

static bool submit_frame(enum usb_frame mode)
{
    if (mode == USB_WIFI) return board_submit_wifi_frame(capture.hex,capture.used) == 0;
    if (mode == USB_TAILNET) return board_submit_tail_frame(capture.hex,capture.used) == 0;
    struct board_msh_provision p;
    return board_decode_msh(capture.hex,capture.used,&p) && ble_console_radio_idle() &&
        dx32_bridge_start(p.address,p.random_address,p.allow_unsecured) == 0;
}

static bool feed_frame(board_console_t *c, uint8_t byte, enum usb_frame mode)
{
    bool cancelled = byte == 3 || esp_timer_get_time() > capture.deadline;
    if (cancelled || byte=='\r' || byte=='\n') {
        /* Ignore a leftover CRLF partner before the first hex character. */
        if (!cancelled && !capture.used && !capture.overflow) return false;
        bool ok = !cancelled && !capture.overflow && submit_frame(mode);
        board_secret_clear(&capture,sizeof(capture));
        const char *reply = mode == USB_WIFI ? (ok ? "PROVISION accepted; credentials volatile\r\n" : "PROVISION rejected\r\n") :
            mode == USB_TAILNET ? (ok ? "TAILNET accepted; credentials volatile\r\n" : "TAILNET rejected\r\n") :
                                  (ok ? "MSH accepted; waiting for BLE\r\n" : "MSH rejected\r\n");
        (void)board_console_write(c,reply);
        return true;
    }
    if (capture.used < sizeof(capture.hex)) capture.hex[capture.used++] = (char)byte;
    else capture.overflow = true;
    return false;
}

static bool wifi_input(void *ctx, board_console_t *c, uint8_t byte)
{
    (void)ctx;
    return feed_frame(c,byte,USB_WIFI);
}

static bool tailnet_input(void *ctx, board_console_t *c, uint8_t byte)
{
    (void)ctx;
    return feed_frame(c,byte,USB_TAILNET);
}

static bool msh_begin(void *ctx, board_console_t *c)
{
    (void)ctx;
    return begin_frame(c,"MSH READY\r\n");
}

static bool msh_input(void *ctx, board_console_t *c, uint8_t byte)
{
    (void)ctx;
    return feed_frame(c,byte,USB_MSH);
}

static void arm(void *ctx, board_console_t *c)
{
    (void)ctx;
    if (dx32_bridge_active() || ble_console_arm() != 0) {
        (void)board_console_write(c,"BLE unavailable or already active\r\n");
    }
}

const board_console_hooks_t board_hooks = {
    .read_status = read_status, .version = version,
    .provision_begin = wifi_begin, .provision_input = wifi_input,
    .tailnet_begin = tailnet_begin, .tailnet_input = tailnet_input,
    .msh_begin = msh_begin, .msh_input = msh_input,
    .ble_arm = arm,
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
    (void)version(NULL);
    board_console_shared_init(&board_shared,lock,unlock,shared_lock);
    board_console_init(&usb,usb_write,NULL,BOARD_CONSOLE_PHYSICAL_USB,&board_shared,&board_hooks,NULL);
    if (board_network_start()!=ESP_OK) ESP_LOGE(TAG,"network unavailable; USB shell remains active");
    ble_console_init();
    (void)board_console_prompt(&usb);
    for (;;) {
        uint32_t passkey;
        if (dx32_bridge_take_passkey(&passkey)) {
            char notice[48];
            (void)snprintf(notice,sizeof(notice),"\r\nDX32 BLE passkey %06lu\r\n",(unsigned long)passkey);
            board_usb_notice(notice);
            board_secret_clear(notice,sizeof(notice));
        }
        uint8_t bytes[64];
        int n = usb_serial_jtag_read_bytes(bytes,sizeof(bytes),pdMS_TO_TICKS(200));
        if (n > 0 && !board_console_feed(&usb,bytes,n)) {
            board_secret_clear(&capture,sizeof(capture));
            board_console_init(&usb,usb_write,NULL,BOARD_CONSOLE_PHYSICAL_USB,&board_shared,&board_hooks,NULL);
            (void)board_console_prompt(&usb);
        }
        board_secret_clear(bytes,sizeof(bytes));
    }
}
