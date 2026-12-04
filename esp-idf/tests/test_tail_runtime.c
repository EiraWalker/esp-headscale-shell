/* SPDX-License-Identifier: Apache-2.0 */
/* Called by test_tail_runtime.py. The sockets/clock/netifs are controlled fixtures. */
#include "../main/tail_services.c"

#include <assert.h>
#include <setjmp.h>
#include <stdarg.h>

/* Synthetic RFC 6598 addresses, never resolved or used on a real network. */
#define VPN UINT32_C(0x64400001)
#define PEER UINT32_C(0x64400002)
#define DENIED UINT32_C(0x64400003)
static struct netif lan = {.name = {'s', 't'}, .num = 7};
static struct netif wg = {.next = &lan, .name = {'w', 'g'}, .num = 7, .up = true, .link_up = true};
struct netif *netif_list = &wg;
board_console_shared_t board_shared;
const board_console_hooks_t board_hooks = {0};
void board_admin_ack(board_admin_session_t *session) { assert(!session->scan_ticket); }
bool board_admin_poll(board_admin_session_t *session, board_console_t *console)
{
    assert(!session->scan_ticket);
    return board_console_poll(console);
}

struct endpoint {
    bool open, nonblock, device, listener;
    uint16_t port;
    uint8_t output[2048];
    size_t used;
};
static struct endpoint sockets[40];
static unsigned next_fd, sleeps, phase, reads, stops;
static uintptr_t ble_session = 1;
static int old_raw_listener, old_raw_client;
static int64_t clock_us;
static bool reject_device = true, armed, data_available;
static uint32_t peer_ip;
static int http_listener = -1, telnet_listener = -1, raw_listener = -1;
static int http_client = -1, telnet_client = -1, raw_client = -1, rejected = -1;
static TaskHandle_t task;
static jmp_buf finish;
static uint8_t binary[1373], notifications[1511];
static uint8_t dx_input[sizeof(binary)];
static size_t dx_used, dx_queued, rx_given, tcp_given;
static unsigned blocked_sends, ack_wait;
static int64_t upload_started, first_slice_completed, ack_at, last_ack_at;
static bool peer_fin, peer_reset, block_upload;
static unsigned fin_polls, blocked_submits, reset_peeks;

static uintptr_t dx_session(void) { return armed ? ble_session : 0; }
static uint16_t dx_port(uintptr_t session, uint32_t binding)
{
    return session == dx_session() && binding == tail_services_raw_generation() ? 4324 : 0;
}
static void dx_stop(uintptr_t session)
{
    if (session != dx_session()) return;
    armed = false;
    ++stops;
    dx_queued = 0;
}
static int dx_read(uintptr_t session, uint8_t *out, size_t capacity, uint32_t timeout)
{
    if (session != dx_session()) return -ENOTCONN;
    assert(armed && !timeout && capacity >= 113);
    assert(!peer_fin && "no fresh BLE reads after TCP EOF");
    if (!data_available || rx_given == sizeof(notifications)) return 0;
    size_t n = sizeof(notifications) - rx_given;
    if (n > 113) n = 113;
    memcpy(out, notifications + rx_given, n);
    rx_given += n;
    return n;
}
static int dx_submit(uintptr_t session, const uint8_t *in, size_t len, uint32_t timeout)
{
    if (session != dx_session()) return -ENOTCONN;
    assert(phase != 10 && "old TCP socket must not send into replacement BLE session");
    assert(armed && timeout > 0 && timeout <= 1000 && !dx_queued && dx_used + len <= sizeof(dx_input));
    if (block_upload) { ++blocked_submits; return 0; }
    const bool slow_upload = phase == 8 || phase == 9;
    const size_t chunk = slow_upload ? 20 : 61;
    const size_t n = len < chunk ? len : chunk;
    memcpy(dx_input + dx_used, in, n);
    dx_queued = n;
    ack_wait = slow_upload ? 0 : 1;
    ack_at = clock_us + (slow_upload ? INT64_C(200000) : 0);
    return n;
}
static int dx_poll(uintptr_t session)
{
    if (session != dx_session()) return -ENOTCONN;
    assert(dx_queued);
    if (clock_us < ack_at) return 0;
    if (ack_wait) { --ack_wait; return 0; }
    size_t n = dx_queued;
    dx_queued = 0;
    dx_used += n;
    last_ack_at = clock_us;
    if (dx_used == 512) first_slice_completed = clock_us;
    return n;
}
static const tail_services_raw_bridge_t hooks = {dx_session, dx_port, dx_stop, dx_read, dx_submit, dx_poll};

esp_err_t esp_netif_tcpip_exec(esp_err_t (*cb)(void *), void *ctx) { return cb(ctx); }
int64_t esp_timer_get_time(void) { return clock_us; }
char *netif_index_to_name(uint8_t index, char *name)
{
    assert(index == 8);
    memcpy(name, "wg7", 4);
    return name;
}
struct netif *netif_find(const char *name)
{
    assert(!strcmp(name, "wg7"));
    return &wg;
}
int xTaskCreate(TaskHandle_t entry, const char *name, int stack, void *ctx, int prio, TaskHandle_t *out)
{
    assert(!task && name && stack && !ctx && prio);
    *out = task = entry;
    return pdPASS;
}
void xTaskNotifyGive(TaskHandle_t entry) { assert(entry == task); }
unsigned ulTaskNotifyTake(int clear, int wait)
{
    assert(clear && wait);
    ++sleeps;
    if (sleeps == 1) {
        assert(!next_fd); /* An unnumbered WG/STA collision never reaches socket(). */
        lan.num = 3;
    } else if (sleeps == 2) {
        assert(next_fd == 2 && !sockets[0].open && !sockets[1].open);
        assert(http_listener < 0 && telnet_listener < 0); /* SO_BINDTODEVICE failed; no fallback. */
        reject_device = false;
    } else {
        assert(phase == 34 && stops == 5 && !armed && !dx_queued);
        for (unsigned i = 0; i < next_fd; ++i) assert(!sockets[i].open);
        longjmp(finish, 1);
    }
    return 0;
}

static int new_fd(void)
{
    assert(next_fd < sizeof(sockets) / sizeof(*sockets));
    sockets[next_fd].open = true;
    return next_fd++;
}
int socket(int family, int type, int protocol)
{
    assert(family == AF_INET && type == SOCK_STREAM && protocol == IPPROTO_TCP);
    return new_fd();
}
int setsockopt(int fd, int level, int option, const void *value, socklen_t len)
{
    assert(sockets[fd].open);
    if (level == IPPROTO_TCP) {
        assert(option == TCP_NODELAY && len == sizeof(int) && *(const int *)value == 1);
        return 0;
    }
    assert(level == SOL_SOCKET);
    if (option == SO_BINDTODEVICE) {
        assert(len == sizeof(struct ifreq) && !strcmp(((const struct ifreq *)value)->ifr_name, "wg7"));
        if (reject_device) return -1;
        sockets[fd].device = true;
    } else {
        assert(option == SO_REUSEADDR || option == SO_SNDTIMEO);
    }
    return 0;
}
int fcntl(int fd, int cmd, ...)
{
    assert(sockets[fd].open && cmd == F_SETFL);
    va_list args;
    va_start(args, cmd);
    assert(va_arg(args, int) == O_NONBLOCK);
    va_end(args);
    sockets[fd].nonblock = true;
    return 0;
}
int bind(int fd, const struct sockaddr *addr, socklen_t len)
{
    const struct sockaddr_in *ipv4 = (const struct sockaddr_in *)addr;
    assert(sockets[fd].open && sockets[fd].device && len == sizeof(*ipv4));
    assert(ipv4->sin_family == AF_INET && ipv4->sin_addr.s_addr == htonl(VPN));
    sockets[fd].port = htons(ipv4->sin_port);
    return 0;
}
int listen(int fd, int backlog)
{
    assert(sockets[fd].open && sockets[fd].device && sockets[fd].nonblock && backlog > 0);
    switch (sockets[fd].port) {
    case 80: http_listener = fd; break;
    case 23: telnet_listener = fd; break;
    case 4324: assert(armed); raw_listener = fd; break;
    default: assert(0);
    }
    sockets[fd].listener = true;
    return 0;
}
int close(int fd)
{
    assert(sockets[fd].open);
    sockets[fd].open = false;
    return 0;
}
int accept(int listener, struct sockaddr *peer, socklen_t *length)
{
    assert(sockets[listener].open && sockets[listener].listener && *length == sizeof(struct sockaddr_in));
    const int fd = new_fd();
    struct sockaddr_in *ipv4 = (struct sockaddr_in *)peer;
    *ipv4 = (struct sockaddr_in){.sin_family = AF_INET, .sin_addr.s_addr = htonl(peer_ip)};
    if (peer_ip != PEER || (listener == raw_listener && raw_client >= 0)) rejected = fd;
    else if (listener == http_listener) http_client = fd;
    else if (listener == telnet_listener) telnet_client = fd;
    else raw_client = fd;
    return fd;
}
ssize_t send(int fd, const void *bytes, size_t len, int flags)
{
    struct endpoint *ep = &sockets[fd];
    assert(ep->open && ep->nonblock && fd != rejected && flags == MSG_DONTWAIT);
    if (fd == raw_client) {
        if (phase == 17 || phase == 18) { errno = EAGAIN; return -1; }
        assert(phase == 8 || phase == 9 || phase == 13 || phase == 21 || peer_fin);
        if (!peer_fin) {
            if ((phase == 8 || phase == 9) && ++blocked_sends % 3 == 1) { errno = EAGAIN; return -1; }
            if (len > 17) len = 17;
        }
    }
    assert(ep->used + len < sizeof(ep->output));
    memcpy(ep->output + ep->used, bytes, len);
    ep->used += len;
    return len;
}
ssize_t recv(int fd, void *bytes, size_t len, int flags)
{
    assert(sockets[fd].open && sockets[fd].nonblock);
    if (flags == (MSG_DONTWAIT | MSG_PEEK)) {
        assert(fd == raw_client && len == 1);
        if (peer_reset) { ++reset_peeks; errno = ECONNRESET; return -1; }
        if (peer_fin) return 0;
        errno = EAGAIN;
        return -1;
    }
    assert(flags == MSG_DONTWAIT);
    if (fd == raw_client) {
        assert(!peer_fin && "TCP reads stop after EOF is observed by peek");
        if (phase == 10) {
            old_raw_listener = raw_listener;
            old_raw_client = raw_client;
            ++ble_session; /* BLE disconnect + USB rearm races with socket recv. */
            dx_used = 0;
            *(uint8_t *)bytes = 0xa5;
            return 1;
        }
        assert((phase == 8 || phase == 9 || phase == 13 || phase == 21 || phase == 30) &&
               tcp_given < sizeof(binary));
        size_t n = sizeof(binary) - tcp_given;
        const size_t slice = phase == 8 && !tcp_given ? 512 : 211;
        if (n > slice) n = slice;
        assert(n <= len);
        memcpy(bytes, binary + tcp_given, n);
        tcp_given += n;
        return n;
    }
    assert(fd == http_client && len >= 4);
    ++reads;
    memcpy(bytes, "GET ", 4);
    return 4;
}

int select(int nfds, fd_set *readable, fd_set *writable, fd_set *errors, struct timeval *timeout)
{
    assert(nfds > http_listener && nfds > telnet_listener && writable && !errors && timeout->tv_usec <= 50000);
    const fd_set watched = *readable, writes = *writable;
    FD_ZERO(readable);
    FD_ZERO(writable);
    ++phase;
    switch (phase) {
    case 1:
        assert(raw_listener < 0 && !armed);
        peer_ip = DENIED;
        FD_SET(telnet_listener, readable);
        return 1;
    case 2:
        assert(rejected >= 0 && !sockets[rejected].open && !sockets[rejected].used);
        peer_ip = PEER;
        FD_SET(telnet_listener, readable);
        FD_SET(http_listener, readable);
        return 2;
    case 3:
        assert(strstr((char *)sockets[telnet_client].output + 9, BOARD_CONSOLE_PROMPT));
        clock_us = INT64_C(2900000);
        assert(FD_ISSET(http_client, &watched));
        FD_SET(http_client, readable);
        return 1;
    case 4:
        /* Trickle data must not extend the original deadline. */
        assert(reads == 1);
        clock_us = INT64_C(3000001);
        FD_SET(http_client, readable);
        return 1;
    case 5:
        assert(!sockets[http_client].open && !sockets[http_client].used && reads == 1);
        assert(raw_listener < 0);
        armed = true;
        return 0;
    case 6:
        assert(raw_listener >= 0 && FD_ISSET(raw_listener, &watched));
        peer_ip = DENIED;
        FD_SET(raw_listener, readable);
        return 1;
    case 7:
        assert(!sockets[rejected].open && !sockets[rejected].used && armed && !stops);
        peer_ip = PEER;
        FD_SET(raw_listener, readable);
        return 1;
    case 8:
        assert(raw_client >= 0 && !sockets[raw_client].used); /* no synthesized prompt */
        assert(FD_ISSET(raw_client, &watched));
        data_available = true;
        upload_started = clock_us;
        FD_SET(raw_client, readable);
        FD_SET(raw_listener, readable); /* an allowed but busy second peer */
        return 2;
    case 9:
        assert(!sockets[rejected].open);
        assert(armed && !stops && "confirmed progress must keep a slow upload alive past 5 s");
        if (dx_used != sizeof(binary) || sockets[raw_client].used != sizeof(notifications)) {
            clock_us += INT64_C(10000);
            assert(clock_us - upload_started < INT64_C(20000000));
            int ready = 0;
            if (tcp_given < sizeof(binary) && FD_ISSET(raw_client, &watched)) {
                FD_SET(raw_client, readable);
                ++ready;
            }
            if (FD_ISSET(raw_client, &writes)) { FD_SET(raw_client, writable); ++ready; }
            --phase;
            return ready;
        }
        assert(first_slice_completed - upload_started > INT64_C(5000000));
        assert(!memcmp(dx_input, binary, sizeof(binary)));
        assert(!memcmp(sockets[raw_client].output, notifications, sizeof(notifications)));
        return 0;
    case 10:
        FD_SET(raw_client, readable);
        return 1;
    case 11:
        assert(!sockets[old_raw_listener].open && !sockets[old_raw_client].open && armed && !stops && !dx_used);
        raw_client = -1;
        return 0;
    case 12:
        assert(sockets[raw_listener].open && armed);
        FD_SET(raw_listener, readable);
        return 1;
    case 13:
        assert(sockets[raw_client].open && armed && !stops);
        rx_given = tcp_given = 0;
        FD_SET(raw_client, readable);
        return 1;
    case 14:
        assert(dx_queued && !dx_used && tcp_given == 211);
        assert(rx_given == 113 && sockets[raw_client].used == 17);
        peer_fin = true; /* SHUT_WR with an ATT write pending and a partial TCP send. */
        return 0;
    case 15:
        if (sockets[raw_client].open) {
            assert(++fin_polls <= 20 && armed && !stops);
            assert(!FD_ISSET(raw_client, &watched));
            --phase;
            if (dx_used == tcp_given && sockets[raw_client].used < 113) {
                assert(FD_ISSET(raw_client, &writes));
                FD_SET(raw_client, writable);
                return 1;
            }
            return 0;
        }
        assert(dx_used == tcp_given && !memcmp(dx_input, binary, tcp_given) &&
               "FIN must drain the entire buffered upload before closing the epoch");
        assert(rx_given == 113 && sockets[raw_client].used == 113);
        assert(!memcmp(sockets[raw_client].output, notifications, 113));
        assert(!armed && stops == 1 && !dx_queued && !sockets[raw_listener].open);
        assert(!tail_services_raw_listening());
        peer_fin = false;
        ++ble_session;
        armed = true;
        raw_client = -1;
        return 0;
    case 16:
        assert(sockets[raw_listener].open && armed && tail_services_raw_listening() == 4324);
        FD_SET(raw_listener, readable);
        return 1;
    case 17:
        assert(sockets[raw_client].open && !sockets[raw_client].used);
        rx_given = 0;
        return 0;
    case 18:
        assert(rx_given == 113 && FD_ISSET(raw_client, &writes));
        clock_us += RAW_SOCKET_TIMEOUT_US;
        return 0;
    case 19:
        assert(!sockets[raw_client].open && !sockets[raw_client].used && !armed && stops == 2);
        assert(!tail_services_raw_listening());
        ++ble_session;
        armed = true;
        raw_client = -1;
        return 0;
    case 20:
        assert(sockets[raw_listener].open && armed && !dx_queued);
        FD_SET(raw_listener, readable);
        return 1;
    case 21:
        assert(sockets[raw_client].open && !sockets[raw_client].used && FD_ISSET(raw_client, &watched));
        dx_used = rx_given = tcp_given = 0;
        upload_started = clock_us;
        FD_SET(raw_client, readable);
        return 1;
    case 22:
        assert(dx_queued && !dx_used && sockets[raw_client].used > 0 && sockets[raw_client].used < 113);
        peer_fin = true;
        clock_us += INT64_C(200000);
        return 0;
    case 23:
        block_upload = true; /* Confirm one ATT write, then reject new submissions without progress. */
        return 0;
    case 24:
        assert(dx_used == 61 && !dx_queued && blocked_submits == 1);
        assert(FD_ISSET(raw_client, &writes));
        clock_us = upload_started + INT64_C(2000000); /* The queued download hits its own deadline. */
        return 0;
    case 25:
        assert(sockets[raw_client].open && !FD_ISSET(raw_client, &writes));
        clock_us = last_ack_at + INT64_C(4998000); /* Must outlive the original slice deadline. */
        return 0;
    case 26:
        assert(sockets[raw_client].open && armed && stops == 2 && blocked_submits == 3);
        clock_us = last_ack_at + INT64_C(5000000);
        return 0;
    case 27:
        assert(!sockets[raw_client].open && !sockets[raw_listener].open && !armed && stops == 3);
        assert(dx_used == 61 && !dx_queued && blocked_submits == 3 && !tail_services_raw_listening());
        block_upload = peer_fin = data_available = false;
        ++ble_session;
        armed = true;
        raw_client = -1;
        return 0;
    case 28:
        FD_SET(raw_listener, readable);
        return 1;
    case 29:
        assert(FD_ISSET(raw_client, &watched) && !sockets[raw_client].used);
        return 0;
    case 30:
        dx_used = 0;
        tcp_given = 700; /* New epoch receives a different range of bytes. */
        FD_SET(raw_client, readable);
        return 1;
    case 31:
        assert(dx_queued && !dx_used && !memcmp(dx_input, binary + 700, dx_queued));
        peer_reset = true;
        return 0;
    case 32:
        assert(reset_peeks == 1 && !sockets[raw_client].open && !sockets[raw_listener].open);
        assert(!dx_used && !dx_queued && !armed && stops == 4 && !tail_services_raw_listening());
        peer_reset = false;
        ++ble_session;
        armed = true;
        raw_client = -1;
        return 0;
    case 33:
        assert(sockets[raw_listener].open && armed && tail_services_raw_generation());
        FD_SET(raw_listener, readable);
        return 1;
    case 34:
        tail_services_update(0);
        assert(!tail_services_raw_generation());
        FD_SET(telnet_client, readable);
        FD_SET(raw_client, readable); /* Revoked policy must not dispatch pending socket data. */
        return 1;
    default:
        assert(0);
        return -1;
    }
}

int main(void)
{
    for (size_t i = 0; i < sizeof(binary); ++i) binary[i] = (uint8_t)(i * 131U);
    for (size_t i = 0; i < sizeof(notifications); ++i) notifications[i] = (uint8_t)(255U - i * 117U);
    wg.ip = htonl(VPN);
    wg.state = wg.output = &wg;
    tail_services_set_raw_bridge(&hooks);
    tail_services_update(VPN);
    assert(!task && !next_fd);
    tail_services_configure(UINT32_C(0x7f000001));
    assert(!task && !next_fd);
    tail_services_configure(PEER);
    assert(task && !next_fd);
    if (!setjmp(finish)) task(NULL);
    puts("Tailnet SDK/socket seam tests passed");
    return 0;
}
