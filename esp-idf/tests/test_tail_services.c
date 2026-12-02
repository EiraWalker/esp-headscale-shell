/* SPDX-License-Identifier: Apache-2.0 */
/* Compile with board_console.c. Host protocol seam; not a test of ESP-IDF sockets. */
#define TAIL_SERVICES_PROTOCOL_TEST
#include "../main/tail_services.c"

#include <assert.h>

static enum http_result request(const char *text)
{
    struct http_input in = {0};
    const size_t len = strlen(text);
    assert(len < sizeof(in.headers));
    memcpy(in.headers, text, len);
    return http_consume(&in, len);
}

static void test_http(void)
{
    assert(request("GET / HTTP/1.0\r\n\r\n") == HTTP_HOME);
    assert(request("GET /healthz HTTP/1.1\r\nHost: board\r\n\r\n") == HTTP_HEALTH);
    assert(request("GET /healthz?debug HTTP/1.1\r\nHost: board\r\n\r\n") == HTTP_NOT_FOUND);
    assert(request("GET http://board/ HTTP/1.0\r\n\r\n") == HTTP_NOT_FOUND);
    assert(request("GET /healthz/ HTTP/1.0\r\n\r\n") == HTTP_NOT_FOUND);
    assert(request("HEAD / HTTP/1.0\r\n\r\n") == HTTP_HEAD_REFUSED);
    assert(request("POST / HTTP/1.1\r\nHost: board\r\nContent-Length: 2\r\n\r\n{}") == HTTP_METHOD_REFUSED);
    assert(request("GET / HTTP/1.1\r\n\r\n") == HTTP_BAD_REQUEST);
    assert(request("GET / HTTP/1.1\r\nHost: board\r\nhost: other\r\n\r\n") == HTTP_BAD_REQUEST);
    assert(request("GET / HTTP/1.1\r\nHost: board\r\nTransfer-Encoding: chunked\r\n\r\n") == HTTP_BAD_REQUEST);
    assert(request("GET / HTTP/1.1\r\nHost: board\r\nContent-Length: 1\r\n\r\n") == HTTP_BAD_REQUEST);
    assert(request("GET / HTTP/1.0\r\nUpgrade: websocket\r\n\r\n") == HTTP_BAD_REQUEST);
    assert(request("GET / HTTP/1.0\r\nContent-Length: 0\r\n\r\n") == HTTP_HOME);
    assert(request("GET / HTTP/1.0\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n") == HTTP_BAD_REQUEST);
    assert(request("GET / HTTP/1.0\r\nX-Test: abc\r\n y\r\n\r\n") == HTTP_BAD_REQUEST);
    assert(request("GET / HTTP/1.0\nHost: board\n\n") == HTTP_INCOMPLETE);

    struct http_input in = {0};
    static const char fragments[] = "GET /healthz HTTP/1.1\r\nHost: board\r\n\r\n";
    for (size_t i = 0; i < sizeof(fragments) - 1; ++i) {
        in.headers[in.used] = fragments[i];
        assert(http_consume(&in, 1) == (i + 2 == sizeof(fragments) ? HTTP_HEALTH : HTTP_INCOMPLETE));
    }
    in = (struct http_input){0};
    memset(in.headers, 'x', sizeof(in.headers));
    assert(http_consume(&in, sizeof(in.headers)) == HTTP_TOO_LARGE);

    char wire[512];
    assert(http_format(wire, sizeof(wire), HTTP_HEALTH) > 0);
    assert(strstr(wire, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 16\r\n"));
    assert(strstr(wire, "\r\n\r\n{\"status\":\"ok\"}\n"));
    assert(http_format(wire, sizeof(wire), HTTP_HOME) > 0);
    assert(strstr(wire, "Content-Type: text/html; charset=utf-8\r\n"));
    assert(strstr(wire, "<a href=/healthz>Health</a>"));
    assert(http_format(wire, sizeof(wire), HTTP_HEAD_REFUSED) > 0);
    assert(strstr(wire, "HTTP/1.1 405 Method Not Allowed\r\n"));
    assert(strstr(wire, "Allow: GET\r\n\r\n") + sizeof("Allow: GET\r\n\r\n") - 1 == wire + strlen(wire));
}

struct fixture {
    uint8_t wire[4096];
    size_t used;
    uint8_t keys[64];
    size_t keys_used;
    board_console_t console;
};

static bool capture_wire(void *ctx, const uint8_t *bytes, size_t len)
{
    struct fixture *f = ctx;
    assert(f->used + len <= sizeof(f->wire));
    memcpy(f->wire + f->used, bytes, len);
    f->used += len;
    return true;
}

static bool capture_key(void *ctx, uint8_t byte)
{
    struct fixture *f = ctx;
    assert(f->keys_used < sizeof(f->keys));
    f->keys[f->keys_used++] = byte;
    return true;
}

static bool console_key(void *ctx, uint8_t byte)
{
    struct fixture *f = ctx;
    return board_console_feed(&f->console, &byte, 1);
}

static void test_telnet(void)
{
    struct fixture f = {0};
    struct telnet telnet;
    telnet_init(&telnet, capture_wire, &f, capture_key);
    assert(telnet_drain(&telnet));
    const uint8_t greeting[] = {255, 251, 1, 255, 251, 3, 255, 253, 3};
    assert(f.used == sizeof(greeting) && !memcmp(f.wire, greeting, f.used));
    f.used = 0;

    const uint8_t input[] = {255, 253, 1, 255, 253, 3, 255, 251, 3,
        255, 251, 31, 'a', '\r', 255, 250, 31, 0, 255, 255, 255, 240, '\n',
        'b', '\r', 0, 255, 244, '\x1b', '[', 'D', 255, 255, 0, '\t', 0xc3, 0xa9};
    for (size_t i = 0; i < sizeof(input); ++i) {
        assert(telnet_input(&telnet, input + i, 1));
        assert(telnet_drain(&telnet));
    }
    const uint8_t keys[] = {'a', '\n', 'b', '\n', 3, '\x1b', '[', 'D', 255, 0, '\t', 0xc3, 0xa9};
    const uint8_t no_naws[] = {255, 254, 31};
    assert(f.keys_used == sizeof(keys) && !memcmp(f.keys, keys, f.keys_used));
    assert(f.used == sizeof(no_naws) && !memcmp(f.wire, no_naws, f.used));

    f.used = 0;
    assert(telnet_output(&telnet, (const uint8_t *)"\x1b[D\r", 4));
    assert(telnet_output(&telnet, (const uint8_t *)"\n\xff\rX\r", 5));
    assert(telnet_drain(&telnet));
    const uint8_t output[] = {27, '[', 'D', '\r', '\n', 255, 255, '\r', 0, 'X', '\r', 0};
    assert(f.used == sizeof(output) && !memcmp(f.wire, output, f.used));
}

static void test_editor(void)
{
    struct fixture f = {0};
    struct telnet telnet;
    telnet_init(&telnet, capture_wire, &f, console_key);
    board_console_init(&f.console, telnet_output, &telnet, 0, NULL, NULL, NULL);
    assert(board_console_prompt(&f.console));
    assert(telnet_drain(&telnet));
    assert(f.used == 9 + sizeof(BOARD_CONSOLE_PROMPT) - 1);
    f.used = 0;

    static const uint8_t command[] = "board ping ac\033[Db\r\377\375\001\n";
    assert(telnet_input(&telnet, command, sizeof(command) - 1));
    assert(telnet_drain(&telnet));
    assert(f.used < sizeof(f.wire));
    f.wire[f.used] = 0;
    assert(strstr((const char *)f.wire, "PONG abc\r\n" BOARD_CONSOLE_PROMPT));
    assert(strstr((const char *)f.wire, "\033["));
    assert(!strstr((const char *)f.wire, BOARD_CONSOLE_PROMPT "\r\n" BOARD_CONSOLE_PROMPT));
}

int main(void)
{
    test_http();
    test_telnet();
    test_editor();
    puts("Tailnet protocol tests passed");
    return 0;
}
