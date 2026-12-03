/* SPDX-License-Identifier: Apache-2.0 */
/* Host fixture: cc -std=c11 -Iesp-idf/main esp-idf/tests/test_lan_protocol.c
 * esp-idf/main/board_console.c -o test_lan_protocol && ./test_lan_protocol
 * Runs the real LAN framing and shared editor with a captured byte stream.
 */
#include <assert.h>
#include <stdio.h>

#ifdef NDEBUG
#error "The LAN fixture requires assertions"
#endif

#define LAN_SHELL_PROTOCOL_TEST 1
#include "../main/lan_shell.c"

typedef struct {
    char out[4096];
    size_t len;
    bool fail;
    bool fail_flush;
} fixture_t;

static bool collect(void *ctx, const uint8_t *data, size_t n)
{
    fixture_t *fixture = ctx;
    if (fixture->fail) {
        return false;
    }
    assert(n < sizeof(fixture->out) - fixture->len);
    memcpy(fixture->out + fixture->len, data, n);
    fixture->len += n;
    fixture->out[fixture->len] = '\0';
    return true;
}

static bool flush(void *ctx)
{
    fixture_t *fixture = ctx;
    return !fixture->fail_flush;
}

static void expect(fixture_t *fixture, const char *expected)
{
    if (strcmp(fixture->out, expected) != 0) {
        fprintf(stderr, "expected: [%s]\n     got: [%s]\n", expected, fixture->out);
        assert(false);
    }
    fixture->len = 0;
    fixture->out[0] = '\0';
}

#define INPUT(text) ((const uint8_t *)(text)), (sizeof(text) - 1)
#define TRY_FEED(text) lan_protocol_feed(&protocol, INPUT(text), flush, &fixture)
#define FEED(text) assert(TRY_FEED(text))

int main(void)
{
    fixture_t fixture = {0};
    lan_protocol_t protocol = {0};
    board_console_shared_t shared;
    board_console_shared_init(&shared, NULL, NULL, NULL);
    board_console_init(&protocol.console, collect, &fixture, 0, &shared, NULL, NULL);

    assert(board_console_prompt(&protocol.console));
    expect(&fixture, "esp-idf> ");

    FEED(":terminal-v1\r\nboard provision\nclear\n:winsize\n");
    expect(&fixture, "Command not available over TLS; type help\r\nesp-idf> "
                     "Command not available over TLS; type help\r\nesp-idf> "
                     "Command not available over TLS; type help\r\nesp-idf> "
                     "Command not available over TLS; type help\r\nesp-idf> ");
    FEED("\nboard pi\r");
    expect(&fixture, "esp-idf> ");
    FEED("ng legacy\r\nboard ping bad\x00\nboard ping recovery\n");
    expect(&fixture, "PONG legacy\r\nesp-idf> Invalid or oversized command\r\nesp-idf> "
                     "PONG recovery\r\nesp-idf> ");

    uint8_t too_long[192];
    memset(too_long, 'a', sizeof(too_long));
    assert(lan_protocol_feed(&protocol, too_long, sizeof(too_long), flush, &fixture));
    FEED("\n");
    expect(&fixture, "Invalid or oversized command\r\nesp-idf> ");

    FEED(":terminal-");
    expect(&fixture, "");
    FEED("v1\nboard ping prefetched\n");
    expect(&fixture, "ZEPHYR TERMINAL 1\r\n\r\nesp-idf> board ping prefetched\r\n"
                     "PONG prefetched\r\nesp-idf> ");
    FEED("board pi");
    expect(&fixture, "board pi");
    FEED("ng raw\x1d\n");
    expect(&fixture, "ng raw\r\nPONG raw\r\nesp-idf> ");

    /* No LAN mode gets physical provisioning or BLE arm hooks. */
    FEED("board provision\nboard ble\n");
    assert(strstr(fixture.out, "PROVISION READY") == NULL);
    assert(strstr(fixture.out, "BLE armed") == NULL);

    fixture.fail = true;
    assert(!TRY_FEED("x"));

    /* An ACK that cannot leave the transport must not execute the raw suffix. */
    fixture = (fixture_t){.fail_flush = true};
    protocol = (lan_protocol_t){0};
    board_console_init(&protocol.console, collect, &fixture, 0, &shared, NULL, NULL);
    assert(!TRY_FEED(":terminal-v1\nboard set must-not-run\n"));
    expect(&fixture, "ZEPHYR TERMINAL 1\r\n");
    assert(board_console_legacy(&protocol.console, INPUT("board get")));
    expect(&fixture, "VALUE 0\r\n");
    puts("LAN framing/editor PASS");
    return 0;
}
