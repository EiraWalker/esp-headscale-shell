/* SPDX-License-Identifier: Apache-2.0 */
#include "board_network.h"
#include "board_context.h"
#include "dx32_bridge.h"
#include "lan_shell.h"
#include "tail_services.h"
#include "provision.h"
#include <errno.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include "sdkconfig.h"
#include "esp_check.h"
#include "esp_event.h"
#include "esp_netif.h"
#include "esp_netif_sntp.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"
#include "lwip/def.h"
#include "microlink.h"
#include "nvs_flash.h"

#define TAG "board-network"
static _Atomic uint32_t sta_ip, tail_ip;
static _Atomic bool wifi_ready, tail_ready;
static QueueHandle_t wifi_in, tail_in;
static struct board_wifi_provision wifi_storage;
static struct board_tail_provision tail_storage;

uint32_t board_sta_address(void) { return atomic_load(&sta_ip); }
uint32_t board_tail_address(void) { return atomic_load(&tail_ip); }
bool board_wifi_provisioned(void) { return atomic_load(&wifi_ready); }

int board_submit_wifi_frame(const char *hex, size_t n)
{
    if (!wifi_in || atomic_load(&wifi_ready)) return -EBUSY;
    struct board_wifi_provision input = {0};
    if (!board_decode_wifi(hex,n,CONFIG_BOARD_WIFI_SSID,&input)) return -EINVAL;
    BaseType_t sent = xQueueSend(wifi_in, &input, 0);
    board_secret_clear(&input,sizeof(input));
    if (sent != pdTRUE) return -EBUSY;
    atomic_store(&wifi_ready,true);
    return 0;
}

int board_submit_tail_frame(const char *hex, size_t n)
{
    if (!tail_in || atomic_load(&tail_ready)) return -EBUSY;
    struct board_tail_provision input = {0};
    if (!board_decode_tail(hex,n,&input)) return -EINVAL;
    BaseType_t sent = xQueueSend(tail_in, &input, 0);
    board_secret_clear(&input,sizeof(input));
    if (sent != pdTRUE) return -EBUSY;
    atomic_store(&tail_ready,true);
    return 0;
}

static void addr_events(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    (void)arg;
    if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
        const ip_event_got_ip_t *event = data;
        atomic_store(&sta_ip, lwip_ntohl(event->ip_info.ip.addr));
    } else if ((base == WIFI_EVENT && id == WIFI_EVENT_STA_DISCONNECTED) ||
               (base == IP_EVENT && id == IP_EVENT_STA_LOST_IP)) {
        atomic_store(&sta_ip, 0);
        atomic_store(&tail_ip, 0);
    }
}

static void network_task(void *unused)
{
    (void)unused;
    xQueueReceive(wifi_in, &wifi_storage, portMAX_DELAY);
    wifi_config_t conf = { .sta = { .threshold.authmode = WIFI_AUTH_WPA2_PSK,
                                    .pmf_cfg = { .capable = true } } };
    memcpy(conf.sta.ssid, wifi_storage.ssid, sizeof(conf.sta.ssid));
    memcpy(conf.sta.password, wifi_storage.password, sizeof(conf.sta.password));
    lan_shell_configure(wifi_storage.lan_psk);
    esp_err_t rc = esp_wifi_set_config(WIFI_IF_STA,&conf);
    board_secret_clear(&conf,sizeof(conf));
    board_secret_clear(&wifi_storage,sizeof(wifi_storage));
    if (rc != ESP_OK || esp_wifi_start() != ESP_OK) {
        ESP_LOGE(TAG,"Wi-Fi setup failed; restart and provision over USB");
        vTaskDelete(NULL);
        return;
    }
    microlink_t *client = NULL;
    bool sntp_started = false, tail_configured = false;
    unsigned reconnect_ticks = 0, client_ticks = 0;
    uint32_t prev_sta = 0, prev_tail = 0;
    bool lan_announced = false;
    for (;;) {
        uint32_t sta = board_sta_address();
        if (!sta && reconnect_ticks++ % 20 == 0) (void)esp_wifi_connect();
        if (sta) reconnect_ticks = 0;
        if (sta != prev_sta) {
            lan_announced = false;
            if (sta && client) (void)microlink_rebind(client);
            prev_sta = sta;
        }
        if (lan_shell_update(sta) && sta && !lan_announced) {
            char addr[16], notice[64];
            microlink_ip_to_str(sta,addr);
            /* Legacy clients treat this as an actual listener-ready marker. */
            (void)snprintf(notice,sizeof(notice),"BOARD TLS ready %s:2323\r\n",addr);
            board_usb_notice(notice);
            lan_announced = true;
        }
        if (sta && !sntp_started) {
            esp_sntp_config_t sntp = ESP_NETIF_SNTP_DEFAULT_CONFIG("pool.ntp.org");
            sntp_started = esp_netif_sntp_init(&sntp) == ESP_OK;
        }
        if (!tail_configured && xQueueReceive(tail_in,&tail_storage,0) == pdTRUE) {
            tail_services_configure(tail_storage.allowed_peer);
            tail_configured = true;
        }
        /* Do not weaken coordinator/DERP certificate checks to work around
         * an unset RTC. Absent time leaves the overlay fail-closed. */
        if (sta && tail_configured && !client && time(NULL) >= 1700000000 && client_ticks++ % 20 == 0) {
            const microlink_config_t config = {
                .auth_key = tail_storage.auth_key, .device_name = CONFIG_BOARD_TAILNET_NAME,
                .ctrl_host = tail_storage.login_server, .enable_derp = true,
                .enable_stun = true, .enable_disco = true, .derp_tls_verify = true,
                .max_peers = 8, .netcheck_override_enabled = true, .netcheck_override_threshold_ms = 10,
            };
            client = microlink_init(&config);
            if (client && microlink_start(client) != ESP_OK) {
                microlink_destroy(client);
                client = NULL;
            }
        }
        uint32_t ip = sta && client && microlink_is_connected(client) ? microlink_get_vpn_ip(client) : 0;
        tail_services_update(ip);
        if (ip != prev_tail) {
            atomic_store(&tail_ip,ip);
            if (ip) {
                char addr[16], notice[64];
                microlink_ip_to_str(ip,addr);
                (void)snprintf(notice,sizeof(notice),"BOARD TAILNET address %s\r\n",addr);
                board_usb_notice(notice);
            }
            prev_tail = ip;
        }
        vTaskDelay(pdMS_TO_TICKS(250));
    }
}

esp_err_t board_network_start(void)
{
    static const tail_services_raw_bridge_t raw = {
        .session = dx32_bridge_session, .stop = dx32_bridge_stop_for,
        .read = dx32_bridge_read_for, .write = dx32_bridge_write_for,
    };
    tail_services_set_raw_bridge(&raw);
    /* Never erase NVS on failure: that would also remove enrolled identity. */
    ESP_RETURN_ON_ERROR(nvs_flash_init(),TAG,"nvs_flash_init");
    ESP_RETURN_ON_ERROR(esp_netif_init(),TAG,"esp_netif_init");
    ESP_RETURN_ON_ERROR(esp_event_loop_create_default(),TAG,"create event loop");
    if (!esp_netif_create_default_wifi_sta()) return ESP_ERR_NO_MEM;
    ESP_RETURN_ON_ERROR(esp_event_handler_register(IP_EVENT,ESP_EVENT_ANY_ID,addr_events,NULL),TAG,"IP events");
    ESP_RETURN_ON_ERROR(esp_event_handler_register(WIFI_EVENT,WIFI_EVENT_STA_DISCONNECTED,addr_events,NULL),TAG,"Wi-Fi events");
    wifi_init_config_t init = WIFI_INIT_CONFIG_DEFAULT();
    ESP_RETURN_ON_ERROR(esp_wifi_init(&init),TAG,"esp_wifi_init");
    ESP_RETURN_ON_ERROR(esp_wifi_set_storage(WIFI_STORAGE_RAM),TAG,"select RAM-only Wi-Fi credentials");
    ESP_RETURN_ON_ERROR(esp_wifi_set_mode(WIFI_MODE_STA),TAG,"select station mode");
    wifi_in = xQueueCreate(1,sizeof(struct board_wifi_provision));
    tail_in = xQueueCreate(1,sizeof(struct board_tail_provision));
    if (!wifi_in || !tail_in) return ESP_ERR_NO_MEM;
    if (xTaskCreate(network_task,"board_network",8192,NULL,5,NULL) != pdPASS) return ESP_ERR_NO_MEM;
    return ESP_OK;
}
