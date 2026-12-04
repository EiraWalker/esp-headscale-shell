"""Run production Tailnet worker logic against deterministic SDK/socket stubs.

This checks the calls the board makes, not lwIP or WireGuard packet acceptance.
Use --scratch to select a directory for disposable compilation outputs.
"""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent

SDK = r'''
#ifndef TAIL_FAKE_SDK_H
#define TAIL_FAKE_SDK_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define ESP_OK 0
#define ESP_ERR_NOT_FOUND 1
#define ESP_ERR_INVALID_STATE 2
#define ESP_LOGW(tag, msg) ((void)(tag), (void)(msg))
#define ESP_LOGI(tag, msg) ((void)(tag), (void)(msg))
#define ESP_LOGE(tag, msg) ((void)(tag), (void)(msg))
typedef int esp_err_t;
esp_err_t esp_netif_tcpip_exec(esp_err_t (*callback)(void *), void *ctx);
int64_t esp_timer_get_time(void);

typedef int portMUX_TYPE;
#define portMUX_INITIALIZER_UNLOCKED 0
#define portENTER_CRITICAL(mux) ((void)(mux))
#define portEXIT_CRITICAL(mux) ((void)(mux))
typedef void (*TaskHandle_t)(void *);
#define pdTRUE 1
#define pdPASS 1
#define pdMS_TO_TICKS(ms) (ms)
unsigned ulTaskNotifyTake(int clear, int wait);
void xTaskNotifyGive(TaskHandle_t task);
int xTaskCreate(TaskHandle_t task, const char *name, int stack, void *ctx, int prio, TaskHandle_t *out);

#define NETIF_NAMESIZE 6
#define NETIF_NO_INDEX 0
struct netif {
    struct netif *next;
    char name[2];
    uint8_t num;
    bool up, link_up;
    uint32_t ip;
    void *state, *output;
};
extern struct netif *netif_list;
#define netif_is_up(n) ((n)->up)
#define netif_is_link_up(n) ((n)->link_up)
#define netif_ip4_addr(n) (&(n)->ip)
#define ip4_addr_get_u32(ip) (*(ip))
#define netif_get_index(n) ((uint8_t)((n)->num + 1))
char *netif_index_to_name(uint8_t index, char *name);
struct netif *netif_find(const char *name);

#define AF_INET 2
#define SOL_SOCKET 1
#define SO_SNDTIMEO 2
#define SO_REUSEADDR 3
#define SO_BINDTODEVICE 4
#define SOCK_STREAM 5
#define IPPROTO_TCP 6
#define F_SETFL 7
#define O_NONBLOCK 8
#define MSG_DONTWAIT 9
#define MSG_PEEK 16
#define TCP_NODELAY 10
struct ifreq { char ifr_name[NETIF_NAMESIZE]; };
struct sockaddr { int sin_family; };
struct sockaddr_in { int sin_family; uint16_t sin_port; struct { uint32_t s_addr; } sin_addr; };
struct timeval { long tv_sec, tv_usec; };
typedef unsigned socklen_t;
typedef uint64_t fd_set;
#define FD_ZERO(p) (*(p) = 0)
#define FD_SET(fd, p) (*(p) |= UINT64_C(1) << (fd))
#define FD_ISSET(fd, p) ((*(p) & (UINT64_C(1) << (fd))) != 0)
#define htons(x) ((uint16_t)(((uint16_t)(x) << 8) | ((uint16_t)(x) >> 8)))
#define htonl(x) (((uint32_t)htons((x) >> 16)) | ((uint32_t)htons(x) << 16))
#define ntohl(x) htonl(x)
int close(int fd);
int bind(int fd, const struct sockaddr *addr, socklen_t len);
int listen(int fd, int backlog);
int socket(int family, int type, int protocol);
int fcntl(int fd, int cmd, ...);
int setsockopt(int fd, int level, int option, const void *value, socklen_t len);
int select(int nfds, fd_set *readable, fd_set *writable, fd_set *errors, struct timeval *timeout);
int accept(int listener, struct sockaddr *peer, socklen_t *length);
ssize_t recv(int fd, void *bytes, size_t len, int flags);
ssize_t send(int fd, const void *bytes, size_t len, int flags);
#endif
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scratch", type=Path)
    args = parser.parse_args()
    cc = os.environ.get("CC") or shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if not cc:
        parser.error("set CC to a C compiler")
    with tempfile.TemporaryDirectory(prefix="tail-runtime-", dir=args.scratch) as scratch:
        root = Path(scratch)
        (root / "tail_fake_sdk.h").write_text(SDK, encoding="ascii")
        for name in ("esp_log.h", "esp_netif.h", "esp_timer.h", "freertos/FreeRTOS.h",
                     "freertos/task.h", "lwip/netif.h", "lwip/sockets.h", "fcntl.h", "unistd.h"):
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('#include "tail_fake_sdk.h"\n', encoding="ascii")
        executable = root / ("test.exe" if os.name == "nt" else "test")
        subprocess.run([cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-I", str(root),
                        str(HERE / "test_tail_runtime.c"), str(HERE.parent / "main" / "board_console.c"),
                        str(HERE.parent / "main" / "provision.c"),
                        "-o", str(executable)], check=True)
        subprocess.run([str(executable)], check=True)


if __name__ == "__main__":
    main()
