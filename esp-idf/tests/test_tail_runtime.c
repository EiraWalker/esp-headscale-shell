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
    uint8_t output[256];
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
static const uint8_t binary[] = {0, 255, '\r', 0, '\r', '\n', 27, '[', 'D', 128};
static uint8_t dx_input[sizeof(binary)];
static size_t dx_used;

static uintptr_t dx_session(void) { return armed ? ble_session : 0; }
static void dx_stop(uintptr_t session)
{
    if (session != dx_session()) return;
    armed = false;
    ++stops;
}
static int dx_read(uintptr_t session, uint8_t *out, size_t capacity, uint32_t timeout)
{
    if (session != dx_session()) return -ENOTCONN;
    assert(armed && !timeout && capacity >= sizeof(binary));
    if (!data_available) return 0;
    data_available = false;
    memcpy(out, binary, sizeof(binary));
    return sizeof(binary);
}
static int dx_write(uintptr_t session, const uint8_t *in, size_t len, uint32_t timeout)
{
    if (session != dx_session()) return -ENOTCONN;
    assert(phase != 9 && "old TCP socket must not send into replacement BLE session");
    assert(armed && timeout > 0 && timeout <= 200 && dx_used + len <= sizeof(dx_input));
    /* Force short writes: the stream may not silently discard a suffix. */
    dx_input[dx_used++] = *in;
    return 1;
}
static const tail_services_raw_bridge_t hooks = {dx_session, dx_stop, dx_read, dx_write};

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
        assert(phase == 12 && stops == 1 && !armed);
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
    case 2324: assert(armed); raw_listener = fd; break;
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
    assert(ep->used + len < sizeof(ep->output));
    memcpy(ep->output + ep->used, bytes, len);
    ep->used += len;
    return len;
}
ssize_t recv(int fd, void *bytes, size_t len, int flags)
{
    assert(sockets[fd].open && sockets[fd].nonblock && flags == MSG_DONTWAIT);
    if (fd == raw_client) {
        if (phase == 9) {
            old_raw_listener = raw_listener;
            old_raw_client = raw_client;
            ++ble_session; /* BLE disconnect + USB rearm races with socket recv. */
            dx_used = 0;
        }
        assert((phase == 8 || phase == 9) && len >= sizeof(binary));
        memcpy(bytes, binary, sizeof(binary));
        return sizeof(binary);
    }
    assert(fd == http_client && len >= 4);
    ++reads;
    memcpy(bytes, "GET ", 4);
    return 4;
}

int select(int nfds, fd_set *readable, fd_set *writable, fd_set *errors, struct timeval *timeout)
{
    assert(nfds > http_listener && nfds > telnet_listener && !writable && !errors && timeout->tv_usec <= 50000);
    const fd_set watched = *readable;
    FD_ZERO(readable);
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
        FD_SET(raw_client, readable);
        FD_SET(raw_listener, readable); /* an allowed but busy second peer */
        return 2;
    case 9:
        assert(dx_used == sizeof(binary) && !memcmp(dx_input, binary, sizeof(binary)));
        assert(sockets[raw_client].used == sizeof(binary) && !memcmp(sockets[raw_client].output, binary, sizeof(binary)));
        assert(!sockets[rejected].open && armed && !stops);
        FD_SET(raw_client, readable);
        return 1;
    case 10:
        assert(!sockets[old_raw_listener].open && !sockets[old_raw_client].open && armed && !stops && !dx_used);
        raw_client = -1;
        return 0;
    case 11:
        assert(sockets[raw_listener].open && armed);
        FD_SET(raw_listener, readable);
        return 1;
    case 12:
        assert(sockets[raw_client].open && armed && !stops);
        tail_services_update(0);
        FD_SET(raw_client, readable);
        FD_SET(telnet_client, readable);
        return 2;
    default:
        assert(0);
        return -1;
    }
}

int main(void)
{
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
