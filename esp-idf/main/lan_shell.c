/* SPDX-License-Identifier: Apache-2.0 */
#include "lan_shell.h"

#include <string.h>

#include "board_console.h"

#define LAN_UPGRADE ":terminal-v1"
#define LAN_ACK "ZEPHYR TERMINAL 1\r\n"

typedef struct {
    board_console_t console;
    uint8_t line[BOARD_CONSOLE_LINE_SIZE - 1];
    size_t used;
    bool invalid, saw_cr, terminal;
} lan_protocol_t;

static bool lan_protocol_feed(lan_protocol_t *protocol, const uint8_t *input, size_t len,
                              bool (*flush)(void *), void *flush_ctx)
{
    for (size_t i = 0; i < len; ++i) {
        if (protocol->terminal) {
            /* The same TLS record can carry the upgrade and the first keystrokes. */
            return board_console_feed(&protocol->console, input + i, len - i);
        }
        uint8_t byte = input[i];
        if (byte == '\r') {
            protocol->saw_cr = true;
        } else if (byte != '\n') {
            if (byte < 32 || byte == 127 || protocol->used == sizeof(protocol->line)) {
                protocol->invalid = true;
            } else {
                protocol->line[protocol->used++] = byte;
            }
        } else {
            bool ok;
            if (protocol->invalid) {
                ok = board_console_write(&protocol->console, "Invalid or oversized command\r\n");
            } else if (!protocol->saw_cr && protocol->used == sizeof(LAN_UPGRADE) - 1 &&
                       memcmp(protocol->line, LAN_UPGRADE, sizeof(LAN_UPGRADE) - 1) == 0) {
                /* Commit the ACK before prefetched raw commands can run. */
                if (!board_console_write(&protocol->console, LAN_ACK) || !flush(flush_ctx)) {
                    return false;
                }
                protocol->terminal = true;
                ok = board_console_write(&protocol->console, "\r\n");
            } else {
                ok = board_console_legacy(&protocol->console, protocol->line, protocol->used);
            }
            protocol->used = 0;
            protocol->invalid = false;
            protocol->saw_cr = false;
            if (!ok || !board_console_prompt(&protocol->console)) {
                return false;
            }
        }
    }
    return true;
}

#ifndef LAN_SHELL_PROTOCOL_TEST

#include <errno.h>
#include <fcntl.h>
#include <unistd.h>

#include "esp_log.h"
#include "esp_netif.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "lwip/sockets.h"
#include "mbedtls/net_sockets.h" /* BIO error constants; lwIP owns the sockets. */
#include "mbedtls/platform_util.h"
#include "mbedtls/ssl.h"
#include "sdkconfig.h"

#include "board_context.h"

#if defined(MBEDTLS_USE_PSA_CRYPTO)
#include "psa/crypto.h"
#endif

#if !defined(MBEDTLS_SSL_SRV_C) || !defined(MBEDTLS_SSL_PROTO_TLS1_2) || \
    !defined(MBEDTLS_KEY_EXCHANGE_PSK_ENABLED) || !defined(MBEDTLS_GCM_C)
#error "LAN shell requires Mbed TLS server, TLS 1.2, PSK key exchange and AES-GCM"
#endif
#if !defined(SO_BINDTODEVICE) || !defined(CONFIG_LWIP_SO_REUSE)
#error "LAN shell requires lwIP SO_BINDTODEVICE and CONFIG_LWIP_SO_REUSE"
#endif

#define LAN_PORT 2323
#define LAN_PSK_SIZE 32
#define LAN_POLL_US 100000
#define LAN_HANDSHAKE_US 5000000
#define LAN_LEGACY_IDLE_US 35000000
#define LAN_WRITE_US 2000000
#define LAN_RETRY_MS 500
#define LAN_TASK_STACK 8192
#define LAN_TASK_PRIORITY 4

static const char *const tag = "lan_shell";
static const unsigned char identity[] = "zephyr-shell";
static const int suites[] = {MBEDTLS_TLS_PSK_WITH_AES_128_GCM_SHA256, 0};

/* Only the TLS worker handles sockets/editor state. Changing IP/key from the
 * supervisor invalidates the entire listener and its sessions by generation.
 */
static portMUX_TYPE request_lock = portMUX_INITIALIZER_UNLOCKED;
static struct {
    uint32_t host_ip, generation;
    uint8_t key[LAN_PSK_SIZE];
    bool have_key, ready, worker_created;
} request;

typedef struct {
    esp_netif_t *sta;
    uint32_t host_ip, generation;
    int64_t recheck_at;
} lan_binding_t;

typedef struct {
    mbedtls_ssl_context ssl;
    lan_binding_t *binding;
    int fd;
    int64_t deadline;
    uint8_t tx[512];
    size_t tx_used;
} lan_peer_t;

static bool sta_matches(const lan_binding_t *binding)
{
    esp_netif_ip_info_t info;
    return binding->sta && esp_netif_is_netif_up(binding->sta) &&
           esp_netif_get_ip_info(binding->sta, &info) == ESP_OK &&
           info.ip.addr == htonl(binding->host_ip);
}

static bool binding_live(lan_binding_t *binding)
{
    portENTER_CRITICAL(&request_lock);
    bool current = binding->generation == request.generation && request.have_key;
    portEXIT_CRITICAL(&request_lock);
    if (!current) {
        return false;
    }
    int64_t now = esp_timer_get_time();
    if (now >= binding->recheck_at) {
        if (!sta_matches(binding)) {
            return false;
        }
        binding->recheck_at = now + LAN_POLL_US;
    }
    return true;
}

static int wait_socket(int fd, bool write, int64_t us)
{
    fd_set fds;
    FD_ZERO(&fds);
    FD_SET(fd, &fds);
    struct timeval timeout = {.tv_sec = 0, .tv_usec = us};
    int rc = select(fd + 1, write ? NULL : &fds, write ? &fds : NULL, NULL, &timeout);
    return rc < 0 && errno == EINTR ? 0 : rc;
}

static bool peer_live(lan_peer_t *peer)
{
    return (!peer->deadline || esp_timer_get_time() < peer->deadline) &&
           binding_live(peer->binding);
}

static bool peer_wait(lan_peer_t *peer, int status)
{
    if (status != MBEDTLS_ERR_SSL_WANT_READ && status != MBEDTLS_ERR_SSL_WANT_WRITE) {
        return false;
    }
    while (peer_live(peer)) {
        int64_t us = LAN_POLL_US;
        if (peer->deadline) {
            int64_t remaining = peer->deadline - esp_timer_get_time();
            if (remaining <= 0) {
                break;
            }
            if (remaining < us) {
                us = remaining;
            }
        }
        int rc = wait_socket(peer->fd, status == MBEDTLS_ERR_SSL_WANT_WRITE, us);
        if (rc != 0) {
            return rc > 0 && peer_live(peer);
        }
    }
    return false;
}

static int peer_read(void *ctx, unsigned char *buf, size_t len)
{
    lan_peer_t *peer = ctx;
    if (!peer_live(peer)) {
        return MBEDTLS_ERR_NET_RECV_FAILED;
    }
    ssize_t n = recv(peer->fd, buf, len, 0);
    if (n >= 0) {
        return (int)n;
    }
    return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR
           ? MBEDTLS_ERR_SSL_WANT_READ : MBEDTLS_ERR_NET_RECV_FAILED;
}

static int peer_write(void *ctx, const unsigned char *buf, size_t len)
{
    lan_peer_t *peer = ctx;
    if (!peer_live(peer)) {
        return MBEDTLS_ERR_NET_SEND_FAILED;
    }
    ssize_t n = send(peer->fd, buf, len, 0);
    if (n >= 0) {
        return (int)n;
    }
    return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR
           ? MBEDTLS_ERR_SSL_WANT_WRITE : MBEDTLS_ERR_NET_SEND_FAILED;
}

static bool flush_output(void *ctx)
{
    lan_peer_t *peer = ctx;
    size_t offset = 0;
    while (offset < peer->tx_used) {
        int n = mbedtls_ssl_write(&peer->ssl, peer->tx + offset, peer->tx_used - offset);
        if (n > 0) {
            offset += n;
        } else if (!peer_wait(peer, n)) {
            return false;
        }
    }
    peer->tx_used = 0;
    return true;
}

static bool collect_output(void *ctx, const uint8_t *data, size_t len)
{
    lan_peer_t *peer = ctx;
    while (len) {
        size_t n = sizeof(peer->tx) - peer->tx_used;
        if (n > len) {
            n = len;
        }
        memcpy(peer->tx + peer->tx_used, data, n);
        peer->tx_used += n;
        data += n;
        len -= n;
        if (peer->tx_used == sizeof(peer->tx) && !flush_output(peer)) {
            return false;
        }
    }
    return true;
}

static int socket_rng(void *unused, unsigned char *buf, size_t len)
{
    (void)unused;
    /* We only negotiate while Wi-Fi is up, supplying hardware RNG entropy. */
    esp_fill_random(buf, len);
    return 0;
}

static int configure_tls(mbedtls_ssl_config *tls, const uint8_t key[LAN_PSK_SIZE])
{
#if defined(MBEDTLS_USE_PSA_CRYPTO)
    if (psa_crypto_init() != PSA_SUCCESS) {
        return -1;
    }
#endif
    int rc = mbedtls_ssl_config_defaults(tls, MBEDTLS_SSL_IS_SERVER,
                                         MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT);
    if (rc != 0) {
        return rc;
    }
    if (!mbedtls_ssl_ciphersuite_from_id(suites[0])) {
        return MBEDTLS_ERR_SSL_FEATURE_UNAVAILABLE;
    }
    mbedtls_ssl_conf_min_tls_version(tls, MBEDTLS_SSL_VERSION_TLS1_2);
    mbedtls_ssl_conf_max_tls_version(tls, MBEDTLS_SSL_VERSION_TLS1_2);
    mbedtls_ssl_conf_ciphersuites(tls, suites);
    mbedtls_ssl_conf_rng(tls, socket_rng, NULL);
#if defined(MBEDTLS_SSL_RENEGOTIATION)
    mbedtls_ssl_conf_renegotiation(tls, MBEDTLS_SSL_RENEGOTIATION_DISABLED);
#endif
    /* With no PSK callback, Mbed TLS validates the supplied identity against
     * this exact byte string; there are no certificate or resumption callbacks.
     */
    return mbedtls_ssl_conf_psk(tls, key, LAN_PSK_SIZE, identity, sizeof(identity) - 1);
}

static void serve_client(int fd, lan_binding_t *binding, const mbedtls_ssl_config *tls)
{
    lan_peer_t peer = {.binding = binding, .fd = fd};
    lan_protocol_t protocol = {0};
    uint8_t input[128] = {0};
    const int one = 1;
    const int idle = 30, interval = 5, count = 3;
    /* Drop a silent dead peer without expiring a healthy idle terminal. */
    if (!sta_matches(binding) || fcntl(fd, F_SETFL, O_NONBLOCK) < 0 ||
            setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)) < 0 ||
            setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &idle, sizeof(idle)) < 0 ||
            setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &interval, sizeof(interval)) < 0 ||
            setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &count, sizeof(count)) < 0 ||
            setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one)) < 0) {
        return;
    }
    mbedtls_ssl_init(&peer.ssl);
    if (mbedtls_ssl_setup(&peer.ssl, tls) != 0) {
        goto done;
    }
    mbedtls_ssl_set_bio(&peer.ssl, &peer, peer_write, peer_read, NULL);
    peer.deadline = esp_timer_get_time() + LAN_HANDSHAKE_US;
    int rc;
    do {
        rc = mbedtls_ssl_handshake(&peer.ssl);
    } while (peer_wait(&peer, rc));
    if (rc != 0 || !peer_live(&peer)) {
        goto done;
    }

    board_console_init(&protocol.console, collect_output, &peer, 0, &board_shared,
                       &board_hooks, NULL);
    peer.deadline = esp_timer_get_time() + LAN_WRITE_US;
    if (!board_console_prompt(&protocol.console) || !flush_output(&peer)) {
        goto done;
    }
    int64_t legacy_until = esp_timer_get_time() + LAN_LEGACY_IDLE_US;
    while (binding_live(binding)) {
        peer.deadline = protocol.terminal ? 0 : legacy_until;
        do {
            rc = mbedtls_ssl_read(&peer.ssl, input, sizeof(input));
        } while (peer_wait(&peer, rc));
        if (rc <= 0 || !peer_live(&peer)) {
            if (rc == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) {
                (void)mbedtls_ssl_close_notify(&peer.ssl); /* Best effort, nonblocking. */
            }
            break;
        }
        legacy_until = esp_timer_get_time() + LAN_LEGACY_IDLE_US;
        peer.deadline = esp_timer_get_time() + LAN_WRITE_US;
        if (!lan_protocol_feed(&protocol, input, (size_t)rc, flush_output, &peer) ||
                !flush_output(&peer)) {
            break;
        }
    }

done:
    mbedtls_ssl_free(&peer.ssl);
    mbedtls_platform_zeroize(&peer, sizeof(peer));
    mbedtls_platform_zeroize(&protocol, sizeof(protocol));
    mbedtls_platform_zeroize(input, sizeof(input));
}

static int open_listener(const lan_binding_t *binding)
{
    struct ifreq device = {0};
    /* IDF's lwIP requires struct ifreq (not a raw string). A successful
     * SO_BINDTODEVICE pins the TCP listener and inherited child PCBs to STA
     * even if the stack would accept the STA destination on another netif.
     */
    if (!sta_matches(binding) ||
            esp_netif_get_netif_impl_name(binding->sta, device.ifr_name) != ESP_OK ||
            device.ifr_name[0] == '\0') {
        return -1;
    }
    int fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (fd < 0) {
        return -1;
    }
    const int one = 1;
    const struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(LAN_PORT),
                                     .sin_addr.s_addr = htonl(binding->host_ip)};
    if (setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, &device, sizeof(device)) < 0 ||
            setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) < 0 ||
            fcntl(fd, F_SETFL, O_NONBLOCK) < 0 ||
            bind(fd, (const struct sockaddr *)&addr, sizeof(addr)) < 0 ||
            listen(fd, 2) < 0 || !sta_matches(binding)) {
        close(fd);
        return -1;
    }
    return fd;
}

static void serve_listener(int fd, lan_binding_t *binding, const mbedtls_ssl_config *tls)
{
    while (binding_live(binding)) {
        int status = wait_socket(fd, false, LAN_POLL_US);
        if (status < 0) {
            break;
        }
        if (status == 0) {
            continue;
        }
        int client = accept(fd, NULL, NULL);
        if (client < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
                continue;
            }
            break;
        }
        if (binding_live(binding)) {
            serve_client(client, binding, tls);
        }
        close(client);
    }
}

static void lan_worker(void *unused)
{
    (void)unused;
    for (;;) {
        lan_binding_t binding = {0};
        uint8_t key[LAN_PSK_SIZE] = {0};
        portENTER_CRITICAL(&request_lock);
        bool enabled = request.have_key && request.host_ip != 0;
        if (enabled) {
            binding.host_ip = request.host_ip;
            binding.generation = request.generation;
            memcpy(key, request.key, sizeof(key));
        }
        portEXIT_CRITICAL(&request_lock);

        if (enabled) {
            binding.sta = esp_netif_get_handle_from_ifkey("WIFI_STA_DEF");
        }
        if (enabled && binding_live(&binding)) {
            mbedtls_ssl_config tls;
            mbedtls_ssl_config_init(&tls);
            int rc = configure_tls(&tls, key);
            mbedtls_platform_zeroize(key, sizeof(key));
            if (rc != 0) {
                ESP_LOGE(tag, "TLS setup failed: %d", rc);
            } else if (binding_live(&binding) && sta_matches(&binding)) {
                int fd = open_listener(&binding);
                if (fd >= 0) {
                    portENTER_CRITICAL(&request_lock);
                    request.ready = binding.generation == request.generation;
                    portEXIT_CRITICAL(&request_lock);
                    serve_listener(fd, &binding, &tls);
                    portENTER_CRITICAL(&request_lock);
                    request.ready = false;
                    portEXIT_CRITICAL(&request_lock);
                    close(fd);
                }
            }
            mbedtls_ssl_config_free(&tls);
        } else {
            mbedtls_platform_zeroize(key, sizeof(key));
        }
        vTaskDelay(pdMS_TO_TICKS(LAN_RETRY_MS));
    }
}

void lan_shell_configure(const uint8_t psk[LAN_PSK_SIZE])
{
    portENTER_CRITICAL(&request_lock);
    mbedtls_platform_zeroize(request.key, sizeof(request.key));
    if (psk) {
        memcpy(request.key, psk, sizeof(request.key));
    }
    request.have_key = psk != NULL;
    request.ready = false;
    ++request.generation;
    portEXIT_CRITICAL(&request_lock);
}

bool lan_shell_update(uint32_t sta_host_ip)
{
    portENTER_CRITICAL(&request_lock);
    if (request.host_ip != sta_host_ip) {
        request.host_ip = sta_host_ip;
        request.ready = false;
        ++request.generation;
    }
    bool start = sta_host_ip && request.have_key && !request.worker_created;
    bool ready = request.ready;
    portEXIT_CRITICAL(&request_lock);
    if (start) {
        bool created = xTaskCreate(lan_worker, "lan_shell", LAN_TASK_STACK, NULL,
                                   LAN_TASK_PRIORITY, NULL) == pdPASS;
        portENTER_CRITICAL(&request_lock);
        request.worker_created = created;
        ready = request.ready;
        portEXIT_CRITICAL(&request_lock);
        if (!created) {
            ESP_LOGE(tag, "cannot allocate LAN shell task");
        }
    }
    return ready;
}
#endif /* LAN_SHELL_PROTOCOL_TEST */
