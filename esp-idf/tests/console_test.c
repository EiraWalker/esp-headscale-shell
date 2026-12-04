/* SPDX-License-Identifier: Apache-2.0 */
#include "../main/board_console.h"
#include "../main/board_network_commands.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* From repo root: cc -std=c11 -Wall -Wextra -Werror -pedantic \
 * esp-idf/tests/console_test.c esp-idf/main/board_console.c -o console_test
 */
#define CHECK(expr) do { \
    if (!(expr)) { \
        fprintf(stderr, "%s:%d: %s\n", __func__, __LINE__, #expr); \
        exit(EXIT_FAILURE); \
    } \
} while (0)

struct capture {
    char data[8192];
    size_t used;
    bool reject;
};

static bool collect(void *ctx, const uint8_t *bytes, size_t len)
{
    struct capture *cap = ctx;
    if (cap->reject) {
        return false;
    }
    CHECK(len < sizeof(cap->data) - cap->used);
    memcpy(cap->data + cap->used, bytes, len);
    cap->used += len;
    cap->data[cap->used] = '\0';
    return true;
}

static void stream(board_console_t *console, const char *bytes)
{
    CHECK(board_console_feed(console, (const uint8_t *)bytes, strlen(bytes)));
}

static void expect(const struct capture *cap, const char *bytes)
{
    if (strcmp(cap->data, bytes) != 0) {
        fprintf(stderr, "expected <%s>\nactual   <%s>\n", bytes, cap->data);
        exit(EXIT_FAILURE);
    }
}

static void test_prompt_echo_and_enter(void)
{
    struct capture cap = {0};
    board_console_t console;
    board_console_init(&console, collect, &cap, 0, NULL, NULL, NULL);
    CHECK(board_console_prompt(&console));
    stream(&console, "board ping ");
    stream(&console, "pc\r");
    stream(&console, "\nboard ping usb\nboard ping raw\r");
    expect(&cap, "esp-idf> board ping pc\r\nPONG pc\r\nesp-idf> "
                 "board ping usb\r\nPONG usb\r\nesp-idf> "
                 "board ping raw\r\nPONG raw\r\nesp-idf> ");
}

static void legacy(board_console_t *console, const char *line)
{
    CHECK(board_console_legacy(console, (const uint8_t *)line, strlen(line)));
}

static void test_legacy_policy_and_shared_value(void)
{
    struct capture a = {0}, b = {0};
    board_console_shared_t shared;
    board_console_t usb, lan;
    board_console_shared_init(&shared, NULL, NULL, NULL);
    board_console_init(&usb, collect, &a, BOARD_CONSOLE_PHYSICAL_USB, &shared, NULL, NULL);
    board_console_init(&lan, collect, &b, 0, &shared, NULL, NULL);
    stream(&usb, "board set \"two words\"\n");
    legacy(&lan, "  board  get  ");
    legacy(&lan, "board echo 'a b'");
    legacy(&lan, "history");
    legacy(&lan, "board \"version\"");
    legacy(&lan, "board version; board provision");
    legacy(&usb, "board provision");
    CHECK(board_console_legacy(&lan, (const uint8_t *)"board ping a\0b", 14));
    expect(&b, "VALUE two words\r\nECHO a b\r\n"
               "Command not available over TLS; type help\r\n"
               "Command not available over TLS; type help\r\n"
               "Command not available over TLS; type help\r\n"
               "Invalid or oversized command\r\n");
    CHECK(strstr(a.data, "\r\nVALUE two words\r\n"));
    CHECK(strstr(a.data, "Command not available over TLS; type help\r\n"));
    legacy(&lan, "board echo \"a\\x1b\"");
    CHECK(strstr(b.data, "Echo requires text without control characters\r\n"));
    b = (struct capture){0};
    legacy(&lan, "board echo \"C:\\data\"");
    legacy(&lan, "board echo \"escaped \\\"quote\\\"\"");
    legacy(&lan, "board echo 'a\\x20b'");
    expect(&b, "ECHO C:\\data\r\nECHO escaped \"quote\"\r\nECHO a b\r\n");
}

static void read_status(void *ctx, board_console_status_t *status)
{
    *status = *(const board_console_status_t *)ctx;
}

static const char *read_version(void *ctx)
{
    (void)ctx;
    return "BOARD esp32s3 ESP-IDF vfixture";
}

static void test_status_net_uptime_and_version_wire_format(void)
{
    const board_console_hooks_t hooks = {.read_status = read_status, .version = read_version};
    board_console_status_t status = {.uptime_ms = UINT64_C(4294967297), .ipv4 = "192.0.2.41"};
    struct capture cap = {0};
    board_console_t console;
    board_console_init(&console, collect, &cap, 0, NULL, &hooks, &status);
    legacy(&console, "board status");
    legacy(&console, "board version");
    legacy(&console, "board uptime");
    legacy(&console, "board net");
    strcpy(status.ipv4, "0.0.0.0");
    legacy(&console, "board net");
    status.provisioned = true;
    legacy(&console, "board net");
    status.net_error = -7;
    legacy(&console, "board net");
    expect(&cap, "BOARD Zephyr 4.5.0 uptime_ms=4294967297 ip=192.0.2.41 net_error=0\r\n"
                 "BOARD esp32s3 ESP-IDF vfixture\r\n"
                 "UPTIME uptime_ms=4294967297\r\n"
                 "NET state=has_ipv4 ipv4=192.0.2.41 net_error=0\r\n"
                 "NET state=awaiting_usb_provision ipv4=0.0.0.0 net_error=0\r\n"
                 "NET state=awaiting_ipv4 ipv4=0.0.0.0 net_error=0\r\n"
                 "NET state=error ipv4=0.0.0.0 net_error=-7\r\n");
}

static void test_editor_over_fragmented_ansi_and_utf8(void)
{
    struct capture cap = {0};
    board_console_t console;
    board_console_init(&console, collect, &cap, 0, NULL, NULL, NULL);
    stream(&console, "board ping markedX\bY\x7f\n");
    CHECK(strstr(cap.data, "\x1b[1D\x1b[J"));
    CHECK(strstr(cap.data, "\r\nPONG marked\r\n"));
    stream(&console, "board ping bXd\x1b[");
    stream(&console, "D\x1b[D\x1b[3");
    stream(&console, "~a\n");
    CHECK(strstr(cap.data, "\r\nPONG bad\r\n"));
    stream(&console, "board echo \xe4");
    stream(&console, "\xb8");
    stream(&console, "\xadX\x1b[D\b\xe6\x96");
    stream(&console, "\x87\x1b[C\n");
    CHECK(strstr(cap.data, "\r\nECHO \xe6\x96\x87X\r\n"));
    stream(&console, "board ver\t\n");
    CHECK(strstr(cap.data, "board version \r\nBOARD esp32s3 ESP-IDF\r\n"));
    stream(&console, "board \t\x15" "board ping done\nclear\n");
    CHECK(strstr(cap.data, "\r\n  status  ping"));
    CHECK(strstr(cap.data, "\r\nPONG done\r\n") && strstr(cap.data, "\x1b[H\x1b[2J"));
}

static void test_history_and_drafts_are_per_stream(void)
{
    struct capture a = {0}, b = {0};
    board_console_t first, second;
    board_console_init(&first, collect, &a, 0, NULL, NULL, NULL);
    board_console_init(&second, collect, &b, 0, NULL, NULL, NULL);
    stream(&first, "board ping ONE\nboard ping TWO\nboard ping draft\x1b[D");
    stream(&second, "\x1b[A\nboard ping LAN\n");
    stream(&first, "\x1b[A\x1b[A\x1b[B\x1b[BA\n");
    CHECK(strstr(a.data, "\r\nPONG drafAt\r\n"));
    stream(&first, "\x1b[A\x1b[A\n");
    const char *twice = strstr(a.data, "\r\nPONG TWO\r\n");
    CHECK(twice && strstr(twice + 1, "\r\nPONG TWO\r\n"));
    stream(&first, "history\n");
    CHECK(strstr(a.data, "1: board ping ONE\r\n"));
    CHECK(!strstr(a.data, "PONG LAN") && !strstr(b.data, "PONG ONE"));
    board_console_init(&first, collect, &a, 0, NULL, NULL, NULL);
    a = (struct capture){0};
    stream(&first, "\x1b[A\n");
    expect(&a, "\r\nesp-idf> ");
}

struct raw_capture {
    unsigned provision_count, tailnet_count, arm_count;
    unsigned msh_count;
    char provision[32], tailnet[32], msh[32];
    size_t provision_len, tailnet_len, msh_len;
};

static bool provision_begin(void *ctx, board_console_t *console)
{
    struct raw_capture *raw = ctx;
    ++raw->provision_count;
    return board_console_write(console, "PROVISION READY\r\n");
}

static bool tailnet_begin(void *ctx, board_console_t *console)
{
    struct raw_capture *raw = ctx;
    ++raw->tailnet_count;
    return board_console_write(console, "TAILNET READY\r\n");
}

static bool msh_begin(void *ctx, board_console_t *console)
{
    struct raw_capture *raw = ctx;
    ++raw->msh_count;
    return board_console_write(console, "MSH READY\r\n");
}

static bool capture_raw(board_console_t *console, char *raw, size_t *len, uint8_t byte)
{
    if (byte == '\n' || byte == '\r' || byte == 3) {
        board_console_write(console, byte == 3 ? "ABORTED\r\n" : "ACCEPTED\r\n");
        return true;
    }
    if (byte == '!') {
        board_console_write(console, "REJECTED\r\n");
        return true;
    }
    CHECK(*len < 31);
    raw[(*len)++] = (char)byte;
    raw[*len] = '\0';
    return false;
}

static bool provision_input(void *ctx, board_console_t *console, uint8_t byte)
{
    struct raw_capture *raw = ctx;
    return capture_raw(console, raw->provision, &raw->provision_len, byte);
}

static bool tailnet_input(void *ctx, board_console_t *console, uint8_t byte)
{
    struct raw_capture *raw = ctx;
    return capture_raw(console, raw->tailnet, &raw->tailnet_len, byte);
}

static bool msh_input(void *ctx, board_console_t *console, uint8_t byte)
{
    struct raw_capture *raw = ctx;
    return capture_raw(console, raw->msh, &raw->msh_len, byte);
}

static int arm(void *ctx, board_console_t *console)
{
    struct raw_capture *raw = ctx;
    ++raw->arm_count;
    board_console_write(console, "BLE arming\r\n");
    return raw->arm_count > 1 ? -16 : 0;
}

static void test_usb_only_hooks_and_no_echo_on_both_raw_frames(void)
{
    static const board_console_hooks_t hooks = {
        .provision_begin = provision_begin, .provision_input = provision_input,
        .tailnet_begin = tailnet_begin, .tailnet_input = tailnet_input, .ble_arm_result = arm,
        .msh_begin = msh_begin, .msh_input = msh_input,
    };
    struct capture usb_cap = {0}, lan_cap = {0};
    struct raw_capture raw = {0};
    board_console_t usb, lan;
    board_console_init(&usb, collect, &usb_cap, BOARD_CONSOLE_PHYSICAL_USB, NULL, &hooks, &raw);
    board_console_init(&lan, collect, &lan_cap, 0, NULL, &hooks, &raw);
    stream(&lan, "board provision\nboard tailnet\nboard ble\n:terminal-v1\nboard ta\t\x15");
    legacy(&lan, "board tailnet");
    legacy(&usb, "board tailnet");
    CHECK(raw.provision_count == 0 && raw.tailnet_count == 0 && raw.arm_count == 0);
    CHECK(strstr(lan_cap.data, "Command requires USB or authorized Tailnet Shell\r\n"));
    CHECK(strstr(lan_cap.data, "Command not available over TLS; type help\r\n"));
    CHECK(!strstr(lan_cap.data, "TERMINAL 1") && !strstr(lan_cap.data, "READY"));
    usb_cap = (struct capture){0};
    stream(&usb, "board provision\r");
    stream(&usb, "\nWIFI-fixture\r");
    stream(&usb, "\nboard tailnet\nTS-fixture\b\x1b[3");
    stream(&usb, "~\x03" "board ble\nhistory\n");
    CHECK(raw.provision_count == 1 && raw.tailnet_count == 1 && raw.arm_count == 1);
    CHECK(strcmp(raw.provision, "WIFI-fixture") == 0);
    CHECK(strcmp(raw.tailnet, "TS-fixture\b\x1b[3~") == 0);
    CHECK(!strstr(usb_cap.data, "WIFI-fixture") && !strstr(usb_cap.data, "TS-fixture"));
    CHECK(strstr(usb_cap.data, "PROVISION READY\r\nACCEPTED\r\nesp-idf> "));
    CHECK(strstr(usb_cap.data, "TAILNET READY\r\nABORTED\r\nesp-idf> "));
    CHECK(strstr(usb_cap.data, "BLE arming\r\nesp-idf> "));
    stream(&usb, "board ble\nretval\n");
    CHECK(strstr(usb_cap.data, "retval\r\n-16\r\n"));
    usb_cap = (struct capture){0};
    stream(&usb, "board tailnet\n!");
    stream(&usb, "SECRET-SUFFIX\r");
    stream(&usb, "\nboard ping after\nhistory\n");
    CHECK(!strstr(usb_cap.data, "SECRET-SUFFIX"));
    CHECK(strstr(usb_cap.data, "REJECTED\r\nesp-idf> board ping after\r\nPONG after\r\n"));
    usb_cap = (struct capture){0};
    lan_cap = (struct capture){0};
    stream(&lan, "board msh\n");
    legacy(&lan, "board msh");
    legacy(&usb, "board msh");
    CHECK(raw.msh_count == 0);
    CHECK(strstr(lan_cap.data, "Command requires USB or authorized Tailnet Shell\r\n"));
    CHECK(strstr(lan_cap.data, "Command not available over TLS; type help\r\n"));
    stream(&usb, "board msh\n02:00:00:00:");
    stream(&usb, "00:01 mode-fixture\r\nhistory\n");
    CHECK(raw.msh_count == 1 && strcmp(raw.msh, "02:00:00:00:00:01 mode-fixture") == 0);
    CHECK(strstr(usb_cap.data, "MSH READY\r\nACCEPTED\r\nesp-idf> history\r\n"));
    CHECK(!strstr(usb_cap.data, "mode-fixture"));
}

static void test_bounds_and_recovery(void)
{
    struct capture cap = {0};
    board_console_shared_t shared;
    board_console_t console;
    char line[258];
    board_console_shared_init(&shared, NULL, NULL, NULL);
    board_console_init(&console, collect, &cap, 0, &shared, NULL, NULL);
    memset(line, 'v', sizeof(line));
    memcpy(line, "board set ", 10);
    line[105] = '\0';
    legacy(&console, line);
    CHECK(cap.used == 103 && strncmp(cap.data, "VALUE v", 7) == 0);
    cap = (struct capture){0};
    line[105] = 'v';
    line[106] = '\0';
    legacy(&console, line);
    legacy(&console, "board get");
    CHECK(strstr(cap.data, "Value must be at most 95 bytes\r\nVALUE v"));
    CHECK(cap.used == strlen("Value must be at most 95 bytes\r\n") + 103);
    cap = (struct capture){0};
    memcpy(line, "board echo ", 11);
    memset(line + 11, 'v', sizeof(line) - 11);
    CHECK(board_console_legacy(&console, (const uint8_t *)line, 191));
    CHECK(cap.used == 187);
    CHECK(board_console_legacy(&console, (const uint8_t *)line, 192));
    line[255] = '\n';
    CHECK(board_console_feed(&console, (const uint8_t *)line, 256));
    CHECK(strstr(cap.data, "\r\nECHO v"));
    line[255] = 'v';
    line[256] = '\n';
    CHECK(board_console_feed(&console, (const uint8_t *)line, 257));
    stream(&console, "board ping final\n");
    CHECK(strstr(cap.data, "Invalid or oversized command\r\nesp-idf> board ping final\r\nPONG final\r\n"));
    cap = (struct capture){0};
    line[256] = '\b';
    line[257] = '\n';
    CHECK(board_console_feed(&console, (const uint8_t *)line, sizeof(line)));
    CHECK(strstr(cap.data, "\r\nECHO v"));
    CHECK(!strstr(cap.data, "Invalid or oversized"));
    cap = (struct capture){0};
    legacy(&console, "board echo \"x\\x9b31m\"");
    expect(&cap, "Echo requires text without control characters\r\n");
}

static void test_retval_is_interactive_and_per_session(void)
{
    struct capture a = {0}, b = {0};
    board_console_t first, second;
    board_console_init(&first, collect, &a, 0, NULL, NULL, NULL);
    board_console_init(&second, collect, &b, 0, NULL, NULL, NULL);
    stream(&first, "board tailnet\nretval\nretval\n");
    CHECK(strstr(a.data, "retval\r\n-1\r\nesp-idf> retval\r\n0\r\n"));
    stream(&second, "retval\n");
    expect(&b, "retval\r\n0\r\nesp-idf> ");
    b = (struct capture){0};
    legacy(&second, "retval");
    expect(&b, "Command not available over TLS; type help\r\n");
}

static void test_write_failure_stops_session_until_reset(void)
{
    struct capture cap = {.reject = true};
    board_console_t console;
    board_console_init(&console, collect, &cap, 0, NULL, NULL, NULL);
    CHECK(!board_console_prompt(&console));
    cap.reject = false;
    CHECK(!board_console_feed(&console, (const uint8_t *)"board ping lost\n", 16));
    CHECK(cap.used == 0);
    board_console_init(&console, collect, &cap, 0, NULL, NULL, NULL);
    stream(&console, "board ping recovered\n");
    expect(&cap, "board ping recovered\r\nPONG recovered\r\nesp-idf> ");
}

static void test_editor_moves_cursor_across_wrap_boundary(void)
{
    struct capture cap = {0};
    board_console_t console;
    const char *padding = "aaaaaaaaaaaaaaaaaaaa" "aaaaaaaaaaaaaaaaaaaa" "aaaaaaaaaaaaaaaaaaa";
    board_console_init(&console, collect, &cap, 0, NULL, NULL, NULL);
    CHECK(board_console_prompt(&console));
    stream(&console, "board echo ");
    stream(&console, padding);
    stream(&console, "XYZ\x1b[D\x1b[D\x1b[DQ\n");
    CHECK(strstr(cap.data, "X\r\nYZ\x1b[1D\x1b[1D\x1b[1A\x1b[80GQ\r\nXYZ"));
    CHECK(strstr(cap.data, "aaaaaaaaQXYZ\r\nesp-idf> "));
}

static void resize_time(void *ctx, board_console_status_t *status)
{
    status->uptime_ms = *(const uint64_t *)ctx;
}

static void test_vt100_resize_is_bounded_and_per_terminal(void)
{
    struct capture a = {0}, b = {0};
    board_console_t narrow, independent;
    uint64_t now = 100;
    const board_console_hooks_t hooks = {.read_status = resize_time};
    static const char query[] = "resize\r\n\x1b" "7\x1b[250B\x1b[250C\x1b[6n\x1b" "8esp-idf> ";
    static const char line[] = "01234567890123456789012345";
    board_console_init(&narrow, collect, &a, 0, NULL, &hooks, &now);
    board_console_init(&independent, collect, &b, 0, NULL, &hooks, &now);
    stream(&narrow, "resize\r");
    expect(&a, query);
    stream(&narrow, "\n\x1b[24;");
    now += 100;
    stream(&narrow, "32R");
    expect(&a, query); /* No CPR bytes echoed, no prompt displacement. */
    a = (struct capture){0};
    stream(&narrow, line);
    expect(&a, "01234567890123456789012\r\n345");
    stream(&independent, "\x1b[24;32R");
    stream(&independent, line);
    expect(&b, line); /* Unrequested CPR cannot change another console. */

    stream(&narrow, "\x03resize default\n");
    CHECK(strstr(a.data, "resize default\r\n\x1b[?3lesp-idf> "));
    a = (struct capture){0};
    stream(&narrow, "resize\n");
    now += 1001;
    stream(&narrow, "\x1b[24;32R");
    a = (struct capture){0};
    stream(&narrow, line);
    expect(&a, line);

    stream(&narrow, "\x03resize\n\x1b[24;0008R");
    a = (struct capture){0};
    stream(&narrow, line);
    expect(&a, line);
    a = (struct capture){0};
    legacy(&narrow, "resize");
    expect(&a, "Command not available over TLS; type help\r\n");
}

static void test_network_management_is_discoverable_on_usb(void)
{
    struct capture cap = {0};
    board_console_t console;
    board_console_init(&console, collect, &cap, BOARD_CONSOLE_PHYSICAL_USB, NULL, NULL, NULL);
    stream(&console, "wifi help\r\nheadscale help\r\n");
    CHECK(strstr(cap.data, "wifi connect \"SSID\""));
    CHECK(strstr(cap.data, "wifi scan"));
    CHECK(strstr(cap.data, "headscale login-server <url>"));
    CHECK(strstr(cap.data, "headscale authkey"));
}

struct net_fixture {
    board_net_request_t requests[16];
    size_t count;
    uint64_t now;
    char server[64];
};

static void net_clock(void *ctx, board_console_status_t *status)
{
    status->uptime_ms = ((struct net_fixture *)ctx)->now;
}

static int record_net(void *ctx, const board_net_request_t *request,
                      board_net_line_fn emit, void *emit_ctx)
{
    struct net_fixture *f = ctx;
    if (request->command == BOARD_NET_HEAD_KEY_TARGET) {
        if (!f->server[0]) return -ENOENT;
        emit(emit_ctx, f->server);
        return 0;
    }
    if (request->command == BOARD_NET_HEAD_URL)
        snprintf(f->server, sizeof(f->server), "%.63s", request->value);
    if (request->command == BOARD_NET_HEAD_KEY && strcmp(request->key_server, f->server)) return -ECANCELED;
    CHECK(f->count < sizeof(f->requests) / sizeof(f->requests[0]));
    f->requests[f->count++] = *request;
    if (request->command == BOARD_NET_HEAD_PEERS) emit(emit_ctx, "No known peers");
    return 0;
}

static void test_network_management_usb_dispatch_and_hidden_input(void)
{
    struct capture cap = {0}, other = {0};
    struct net_fixture f = {0};
    board_console_t usb, remote;
    const board_console_hooks_t hooks = {.network_command = record_net, .read_status = net_clock};
    board_console_init(&usb, collect, &cap, BOARD_CONSOLE_PHYSICAL_USB, NULL, &hooks, &f);
    board_console_init(&remote, collect, &other, 0, NULL, &hooks, &f);
    stream(&remote, "wifi connect \"Access Point\"\nheadscale authkey\nheadscale down\n");
    legacy(&remote, "headscale up");
    CHECK(f.count == 0 && strstr(other.data, "requires USB or authorized Tailnet Shell"));
    CHECK(!strstr(other.data, "(hidden"));

    stream(&usb, "wifi connect \"Access Point\"\r");
    CHECK(f.count == 0 && strstr(cap.data, "Wi-Fi password (hidden"));
    stream(&usb, "\nprivate-passwordX\b\r\n");
    CHECK(f.count == 1 && f.requests[0].command == BOARD_NET_WIFI_CONNECT);
    CHECK(strcmp(f.requests[0].ssid, "Access Point") == 0);
    CHECK(strcmp(f.requests[0].value, "private-password") == 0);
    stream(&usb, "wifi connect \"12345678901234567890123456789012\"\n\n");
    CHECK(f.count == 2 && strlen(f.requests[1].ssid) == 32 && f.requests[1].value[0] == 0);
    stream(&usb, "wifi connect \"123456789012345678901234567890123\"\n");
    stream(&usb, "headscale authkey\n");
    CHECK(f.count == 2 && strstr(cap.data, "Set headscale login-server before headscale authkey"));
    CHECK(!strstr(cap.data, "PreAuthKey (hidden)"));
    stream(&usb, "headscale login-server https://controller.test:8443\n");
    stream(&usb, "headscale authkey\nfixture-cancel\x03");
    stream(&usb, "headscale authkey\nfixture-timeout");
    f.now += 30000;
    CHECK(board_console_poll(&usb));
    stream(&usb, "fixture-late\r");
    stream(&usb, "\nwifi connect AP\nshort\nheadscale authkey\n\n");
    CHECK(f.count == 3 && strstr(cap.data, "timed out") && strstr(cap.data, "cancelled"));
    stream(&usb, "headscale authkey\nfixture-head-key\n");
    CHECK(f.count == 4 && f.requests[2].command == BOARD_NET_HEAD_URL);
    CHECK(strcmp(f.requests[2].value, "https://controller.test:8443") == 0);
    CHECK(f.requests[3].command == BOARD_NET_HEAD_KEY);
    CHECK(strcmp(f.requests[3].key_server, "https://controller.test:8443") == 0);
    CHECK(strcmp(f.requests[3].value, "fixture-head-key") == 0);
    stream(&usb, "wifi scan\nwifi disconnect\nwifi reconnect\nwifi status\nheadscale up\n"
                 "headscale down\nheadscale status\nheadscale peers\nheadscale reconnect\nhistory\n");
    const enum board_net_command expected[] = {
        BOARD_NET_WIFI_SCAN, BOARD_NET_WIFI_DISCONNECT, BOARD_NET_WIFI_RECONNECT, BOARD_NET_WIFI_STATUS,
        BOARD_NET_HEAD_UP, BOARD_NET_HEAD_DOWN, BOARD_NET_HEAD_STATUS, BOARD_NET_HEAD_PEERS, BOARD_NET_HEAD_RECONNECT,
    };
    CHECK(f.count == 4 + sizeof(expected) / sizeof(expected[0]));
    for (size_t i = 0; i < sizeof(expected) / sizeof(expected[0]); ++i) CHECK(f.requests[4+i].command == expected[i]);
    CHECK(strstr(cap.data, "No known peers"));
    CHECK(!strstr(cap.data, "private-password") && !strstr(cap.data, "fixture-"));
}

static void test_authkey_capture_stays_bound_across_admin_sessions(void)
{
    struct capture local = {0}, remote = {0};
    struct net_fixture f = {0};
    board_console_t usb, tail;
    const board_console_hooks_t hooks = {.network_command = record_net, .read_status = net_clock};
    board_console_init(&usb, collect, &local, BOARD_CONSOLE_PHYSICAL_USB, NULL, &hooks, &f);
    board_console_init(&tail, collect, &remote, BOARD_CONSOLE_AUTHORIZED_TAILNET, NULL, &hooks, &f);
    stream(&usb, "headscale login-server https://first.test\nheadscale authkey\n");
    CHECK(f.count == 1 && strstr(local.data, "PreAuthKey (hidden)"));
    stream(&tail, "headscale login-server https://second.test\n");
    stream(&usb, "fixture-stale-key\n");
    CHECK(f.count == 2 && strstr(local.data, "Login server changed; run headscale authkey again"));
    CHECK(!strstr(local.data, "fixture-stale-key") && !strstr(remote.data, "fixture-stale-key"));
    stream(&usb, "headscale authkey\nfixture-fresh-key\n");
    CHECK(f.count == 3 && f.requests[2].command == BOARD_NET_HEAD_KEY);
    CHECK(strcmp(f.requests[2].key_server, "https://second.test") == 0);
    CHECK(!strstr(local.data, "fixture-fresh-key"));
}

static void test_authorized_tailnet_has_usb_command_permissions(void)
{
    struct capture local = {0}, remote = {0};
    struct net_fixture usb_calls = {0}, tail_calls = {0};
    board_console_t usb, tail;
    const board_console_hooks_t hooks = {.network_command = record_net, .read_status = net_clock};
    const char *input = "help\nwifi help\nheadscale help\nboard --help\n"
        "wifi scan\nwifi connect AP\nprivate-tail-password\nwifi disconnect\nwifi reconnect\nwifi status\n"
        "headscale login-server https://controller.test\nheadscale authkey\nprivate-tail-key\nheadscale up\n"
        "headscale down\nheadscale status\nheadscale peers\nheadscale reconnect\nhistory\n";
    board_console_init(&usb, collect, &local, BOARD_CONSOLE_PHYSICAL_USB, NULL, &hooks, &usb_calls);
    board_console_init(&tail, collect, &remote, BOARD_CONSOLE_AUTHORIZED_TAILNET, NULL, &hooks, &tail_calls);
    stream(&usb, input);
    stream(&tail, input);
    CHECK(usb_calls.count == 12 && tail_calls.count == usb_calls.count);
    for (size_t i = 0; i < usb_calls.count; ++i) {
        CHECK(tail_calls.requests[i].command == usb_calls.requests[i].command);
        CHECK(strcmp(tail_calls.requests[i].ssid, usb_calls.requests[i].ssid) == 0);
        CHECK(strcmp(tail_calls.requests[i].value, usb_calls.requests[i].value) == 0);
    }
    CHECK(strcmp(local.data, remote.data) == 0);
    CHECK(!strstr(remote.data, "private-tail-"));

    static const board_console_hooks_t framed = {
        .provision_begin = provision_begin, .provision_input = provision_input,
        .tailnet_begin = tailnet_begin, .tailnet_input = tailnet_input,
        .msh_begin = msh_begin, .msh_input = msh_input, .ble_arm_result = arm,
    };
    struct raw_capture raw = {0};
    remote = (struct capture){0};
    board_console_init(&tail, collect, &remote, BOARD_CONSOLE_AUTHORIZED_TAILNET, NULL, &framed, &raw);
    stream(&tail, "board provision\nfixture-wifi\nboard tailnet\nfixture-tail\nboard msh\nfixture-msh\nboard ble\n");
    CHECK(raw.provision_count == 1 && raw.tailnet_count == 1 && raw.msh_count == 1 && raw.arm_count == 1);
    CHECK(!strstr(remote.data, "fixture-"));
    legacy(&tail, "board tailnet");
    CHECK(raw.tailnet_count == 1);
}

static void check_completion(unsigned flags, const char *input, const char *expected,
                             const char *listed, const char *not_listed)
{
    struct capture cap = {0};
    board_console_t console;
    board_console_init(&console, collect, &cap, flags, NULL, NULL, NULL);
    stream(&console, input);
    CHECK(console.len == strlen(expected));
    CHECK(memcmp(console.line, expected, console.len) == 0);
    if (listed) CHECK(strstr(cap.data, listed));
    if (not_listed) CHECK(!strstr(cap.data, not_listed));
}

static void test_network_tab_completion(void)
{
    const unsigned admins[] = {BOARD_CONSOLE_PHYSICAL_USB, BOARD_CONSOLE_AUTHORIZED_TAILNET};
    for (size_t i = 0; i < sizeof(admins) / sizeof(admins[0]); ++i) {
        const unsigned flags = admins[i];
        check_completion(flags, "wi\t", "wifi ", NULL, NULL);
        check_completion(flags, "heads\t", "headscale ", NULL, NULL);
        check_completion(flags, "wifi \t", "wifi ",
                         "  scan  connect  disconnect  reconnect  status  help", NULL);
        check_completion(flags, "headscale \t", "headscale ",
                         "  login-server  authkey  up  down  status  peers  reconnect  help", NULL);
        check_completion(flags, "wifi s\t", "wifi s", "  scan  status", NULL);
        check_completion(flags, "wifi sc\t", "wifi scan ", NULL, NULL);
        check_completion(flags, "wifi st\t", "wifi status ", NULL, NULL);
        check_completion(flags, "wifi c\t", "wifi connect ", NULL, NULL);
        check_completion(flags, "wifi d\t", "wifi disconnect ", NULL, NULL);
        check_completion(flags, "wifi r\t", "wifi reconnect ", NULL, NULL);
        check_completion(flags, "wifi h\t", "wifi help ", NULL, NULL);
        check_completion(flags, "headscale l\t", "headscale login-server ", NULL, NULL);
        check_completion(flags, "headscale a\t", "headscale authkey ", NULL, NULL);
        check_completion(flags, "headscale u\t", "headscale up ", NULL, NULL);
        check_completion(flags, "headscale d\t", "headscale down ", NULL, NULL);
        check_completion(flags, "headscale s\t", "headscale status ", NULL, NULL);
        check_completion(flags, "headscale p\t", "headscale peers ", NULL, NULL);
        check_completion(flags, "headscale r\t", "headscale reconnect ", NULL, NULL);
        check_completion(flags, "headscale h\t", "headscale help ", NULL, NULL);
        check_completion(flags, "  wifi   sc\t", "  wifi   scan ", NULL, NULL);
        check_completion(flags, "wifi xyz\t", "wifi xyz", NULL, NULL);
        check_completion(flags, "wifi connect AP\t", "wifi connect AP", NULL, NULL);
        check_completion(flags, "wifi con AP\x1b[D\x1b[D\x1b[D\t", "wifi connect AP", NULL, NULL);
        check_completion(flags, "board ver\t", "board version ", NULL, NULL);
    }

    /* LAN TLS and Android BLE consoles are not administrative. */
    check_completion(0, "wi\t", "wi", NULL, NULL);
    check_completion(0, "heads\t", "heads", NULL, NULL);
    check_completion(0, "\t", "", "  board  clear  help  history  resize  retval", "headscale");
    check_completion(0, "wifi \t", "wifi ", NULL, "  scan");
    check_completion(0, "headscale \t", "headscale ", NULL, "  authkey");
    check_completion(0, "board pr\t", "board pr", NULL, "  provision");
    check_completion(0, "board ver\t", "board version ", NULL, NULL);
}

int main(void)
{
    test_network_tab_completion();
    test_authorized_tailnet_has_usb_command_permissions();
    test_network_management_is_discoverable_on_usb();
    test_network_management_usb_dispatch_and_hidden_input();
    test_authkey_capture_stays_bound_across_admin_sessions();
    test_prompt_echo_and_enter();
    test_legacy_policy_and_shared_value();
    test_status_net_uptime_and_version_wire_format();
    test_editor_over_fragmented_ansi_and_utf8();
    test_history_and_drafts_are_per_stream();
    test_usb_only_hooks_and_no_echo_on_both_raw_frames();
    test_bounds_and_recovery();
    test_vt100_resize_is_bounded_and_per_terminal();
    test_retval_is_interactive_and_per_session();
    test_write_failure_stops_session_until_reset();
    test_editor_moves_cursor_across_wrap_boundary();
    puts("Board console host acceptance passed");
    return EXIT_SUCCESS;
}
