/* SPDX-License-Identifier: Apache-2.0 */
#include "board_console.h"

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

enum { DEFAULT_COLUMNS = 80, MAX_TERMINAL_COLUMNS = 250, RESIZE_REPLY_MS = 1000,
       SECRET_TIMEOUT_MS = 30000 };

void board_console_shared_init(board_console_shared_t *shared, board_console_lock_fn lock,
                               board_console_lock_fn unlock, void *ctx)
{
    *shared = (board_console_shared_t){.value = "0", .ctx = ctx};
    if (lock && unlock) {
        shared->lock = lock;
        shared->unlock = unlock;
    }
}

void board_console_init(board_console_t *console, board_console_write_fn write, void *write_ctx,
                        unsigned flags, board_console_shared_t *shared,
                        const board_console_hooks_t *hooks, void *hook_ctx)
{
    memset(console, 0, sizeof(*console));
    console->write = write;
    console->write_ctx = write_ctx;
    console->flags = flags;
    console->shared = shared;
    console->hooks = hooks;
    console->hook_ctx = hook_ctx;
    console->terminal_columns = DEFAULT_COLUMNS;
}

static bool write_bytes(board_console_t *console, const void *bytes, size_t len)
{
    if (!console->failed && len &&
        (!console->write || !console->write(console->write_ctx, bytes, len))) {
        console->failed = true;
    }
    return !console->failed;
}

bool board_console_write(board_console_t *console, const char *text)
{
    return write_bytes(console, text, strlen(text));
}

bool board_console_prompt(board_console_t *console)
{
    return board_console_write(console, BOARD_CONSOLE_PROMPT);
}

static void reply(board_console_t *console, const char *prefix, const char *text)
{
    board_console_write(console, prefix);
    board_console_write(console, text);
    board_console_write(console, "\r\n");
}

typedef enum {
    CMD_STATUS, CMD_PING, CMD_SET, CMD_GET, CMD_VERSION, CMD_UPTIME, CMD_ECHO, CMD_NET,
    CMD_PROVISION, CMD_TAILNET, CMD_MSH, CMD_BLE
} command_id_t;

typedef struct {
    command_id_t id;
    const char *name;
    const char *help;
    bool argument;
    bool admin_only;
} command_t;

static const command_t commands[] = {
    {CMD_STATUS, "status", "Show uptime and LAN address", false, false},
    {CMD_PING, "ping", "Echo a token with a PONG prefix", true, false},
    {CMD_SET, "set", "Set volatile text (one quoted argument)", true, false},
    {CMD_GET, "get", "Get volatile text", false, false},
    {CMD_VERSION, "version", "Show board target and firmware release", false, false},
    {CMD_UPTIME, "uptime", "Show milliseconds since boot", false, false},
    {CMD_ECHO, "echo", "Print one text argument (quote spaces)", true, false},
    {CMD_NET, "net", "Show LAN IPv4 and provisioning progress (no credentials)", false, false},
    {CMD_PROVISION, "provision", "Start no-echo Wi-Fi provisioning", false, true},
    {CMD_TAILNET, "tailnet", "Start no-echo Tailnet provisioning", false, true},
    {CMD_MSH, "msh", "Start no-echo MSH device and mode selection", false, true},
    {CMD_BLE, "ble", "Arm BLE shell pairing", false, true},
};
#define COMMAND_COUNT (sizeof(commands) / sizeof(commands[0]))

static const char invalid[] = "Invalid or oversized command";
static const char unavailable[] = "Command not available over TLS; type help";

static const char admin_required[] = "Command requires USB or authorized Tailnet Shell";

static bool is_admin(const board_console_t *console)
{
    return (console->flags & (BOARD_CONSOLE_PHYSICAL_USB | BOARD_CONSOLE_AUTHORIZED_TAILNET)) != 0;
}

static const command_t *find_command(const char *word, size_t len)
{
    for (size_t i = 0; i < COMMAND_COUNT; ++i) {
        if (strlen(commands[i].name) == len && memcmp(word, commands[i].name, len) == 0) {
            return &commands[i];
        }
    }
    return NULL;
}

static bool has_gatt_control(const board_console_t *console)
{
    return (console->flags & BOARD_CONSOLE_PHYSICAL_USB) && console->hooks && console->hooks->gatt_command;
}

static const char *const gatt_verbs[] = {"config", "help", "reconnect", "retry", "scan", "scan-results",
                                         "start", "status", "stop"};

static bool word_is(const char *word, size_t len, const char *expected)
{
    return strlen(expected) == len && memcmp(word, expected, len) == 0;
}

static const char *skip_spaces(const char *text)
{
    return text + strspn(text, " ");
}

static bool legacy_allowed(const char *line)
{
    const char *root = skip_spaces(line);
    size_t root_len = strcspn(root, " ");
    const char *verb = skip_spaces(root + root_len);
    size_t verb_len = strcspn(verb, " ");
    const bool has_extra = *skip_spaces(verb + verb_len) != '\0';
    if (word_is(root, root_len, "help")) {
        return verb_len == 0;
    }
    if (!word_is(root, root_len, "board")) {
        return false;
    }
    if (verb_len == 0 || word_is(verb, verb_len, "-h") || word_is(verb, verb_len, "--help")) {
        return !has_extra;
    }
    const command_t *command = find_command(verb, verb_len);
    return command && !command->admin_only;
}

static void board_help(board_console_t *console, bool legacy_mode)
{
    reply(console, "", "ESP32-S3 board commands");
    for (size_t i = 0; i < COMMAND_COUNT; ++i) {
        if (!commands[i].admin_only || (!legacy_mode && is_admin(console))) {
            board_console_write(console, "  ");
            board_console_write(console, commands[i].name);
            reply(console, " - ", commands[i].help);
        }
    }
}

static int hex_digit(unsigned char byte)
{
    if (byte >= '0' && byte <= '9') {
        return byte - '0';
    }
    if ((byte | 32) >= 'a' && (byte | 32) <= 'f') {
        return (byte | 32) - 'a' + 10;
    }
    return -1;
}

/* Caller consumed the backslash and checked that another byte follows. */
static unsigned char escape_argument(const char **in, char quote)
{
    const unsigned char byte = (unsigned char)**in;
    if (!quote || byte == (unsigned char)quote) {
        ++*in;
        return byte;
    }
    const char *digits = *in + 1;
    unsigned int value = 0;
    size_t count = 0;
    if (byte == 'x') {
        for (int digit; count < 2 && (digit = hex_digit((unsigned char)digits[count])) >= 0; ++count) {
            value = value * 16U + (unsigned int)digit;
        }
    } else if (byte == '0') {
        for (; count < 3 && digits[count] >= '0' && digits[count] <= '7'; ++count) {
            value = value * 8U + (unsigned int)(digits[count] - '0');
        }
    }
    if (count) {
        *in = digits + count;
        return (unsigned char)value;
    }
    return '\\';
}

/* Compact quoted tokens in place. This is one command, not a script: no
 * substitution, separators, globbing, or chaining goes through dispatch.
 */
static size_t tokenize(char *line, char **argv, size_t capacity, bool *has_control)
{
    size_t argc = 0;
    char *out = line;
    const char *in = skip_spaces(line);
    while (*in) {
        char quote = 0;
        if (argc == capacity) {
            return 0;
        }
        argv[argc++] = out;
        while (*in && (*in != ' ' || quote)) {
            unsigned char byte = (unsigned char)*in++;
            if (byte == '\\') {
                if (!*in) {
                    return 0;
                }
                byte = escape_argument(&in, quote);
            } else if (quote && byte == (unsigned char)quote) {
                quote = 0;
                continue;
            } else if (!quote && (byte == '\'' || byte == '"')) {
                quote = (char)byte;
                continue;
            }
            *has_control |= byte < 32 || byte == 127;
            *out++ = (char)(byte ? byte : 1U);
        }
        if (quote) {
            return 0;
        }
        in = skip_spaces(in);
        *out++ = '\0';
    }
    return argc;
}

static void snapshot_status(board_console_t *console, board_console_status_t *status)
{
    *status = (board_console_status_t){.ipv4 = "0.0.0.0"};
    if (console->hooks && console->hooks->read_status) {
        console->hooks->read_status(console->hook_ctx, status);
    }
    status->ipv4[sizeof(status->ipv4) - 1] = '\0';
    if (!status->ipv4[0]) {
        strcpy(status->ipv4, "0.0.0.0");
    }
}

static void show_status(board_console_t *console, command_id_t id)
{
    char line[112];
    board_console_status_t status;
    snapshot_status(console, &status);
    if (id == CMD_STATUS) {
        /* Keep the historical status wire ID for the provisioner and saved
         * clients; board version reports the actual running firmware.
         */
        snprintf(line, sizeof(line), "BOARD Zephyr 4.5.0 uptime_ms=%" PRIu64
                 " ip=%s net_error=%" PRId32, status.uptime_ms, status.ipv4, status.net_error);
    } else if (id == CMD_UPTIME) {
        snprintf(line, sizeof(line), "UPTIME uptime_ms=%" PRIu64, status.uptime_ms);
    } else {
        const char *state = status.net_error ? "error" :
                            strcmp(status.ipv4, "0.0.0.0") ? "has_ipv4" :
                            status.provisioned ? "awaiting_ipv4" : "awaiting_usb_provision";
        snprintf(line, sizeof(line), "NET state=%s ipv4=%s net_error=%" PRId32,
                 state, status.ipv4, status.net_error);
    }
    reply(console, "", line);
}

static bool help_word(const char *word)
{
    return strcmp(word, "-h") == 0 || strcmp(word, "--help") == 0;
}

static int resize_terminal(board_console_t *console, size_t argc, char **argv)
{
    if (argc == 2 && help_word(argv[1])) {
        reply(console, "", "resize [default]: query terminal width or reset to 80 columns");
        return 0;
    }
    const bool reset = argc == 2 && strcmp(argv[1], "default") == 0;
    if (argc != 1 && !reset) {
        reply(console, "", "Usage: resize [default]");
        return -EINVAL;
    }
    console->terminal_columns = DEFAULT_COLUMNS;
    console->resize_pending = !reset;
    if (reset) {
        board_console_write(console, "\x1b[?3l");
    } else {
        board_console_status_t status;
        snapshot_status(console, &status);
        console->resize_started_ms = status.uptime_ms;
        /* CSI 6 n requests the cursor report before the saved position is
         * restored. Do not occupy a transport worker waiting for a reply. */
        board_console_write(console, "\x1b" "7\x1b[250B\x1b[250C\x1b[6n\x1b" "8");
    }
    return 0;
}

static int value_command(board_console_t *console, const char *value)
{
    board_console_shared_t *shared = console->shared;
    char snapshot[BOARD_CONSOLE_VALUE_SIZE];
    if (!shared) {
        reply(console, "", "Shared value unavailable");
        return -ENOTSUP;
    }
    if (value && strlen(value) >= sizeof(shared->value)) {
        reply(console, "", "Value must be at most 95 bytes");
        return -EMSGSIZE;
    }
    if (shared->lock) {
        shared->lock(shared->ctx);
    }
    if (value) {
        strcpy(shared->value, value);
    } else {
        strcpy(snapshot, shared->value);
    }
    if (shared->unlock) {
        shared->unlock(shared->ctx);
    }
    reply(console, "VALUE ", value ? value : snapshot);
    return 0;
}

static void show_history(board_console_t *console);
static uint8_t utf8_length(uint8_t initial);
static uint32_t decode(const char *text, size_t len);

static bool valid_utf8(const char *text)
{
    for (size_t remaining = strlen(text); remaining;) {
        if (decode(text, remaining) == UINT32_MAX) {
            return false;
        }
        uint8_t n = utf8_length((uint8_t)*text);
        text += n;
        remaining -= n;
    }
    return true;
}

static int start_capture(board_console_t *console, command_id_t id)
{
    static const board_console_hooks_t empty_hooks = {0};
    const board_console_hooks_t *hooks = console->hooks ? console->hooks : &empty_hooks;
    bool (*begin)(void *, board_console_t *) = NULL;
    bool (*input)(void *, board_console_t *, uint8_t) = NULL;
    const char *missing = "Provisioning unavailable";
    switch (id) {
    case CMD_PROVISION:
        begin = hooks->provision_begin;
        input = hooks->provision_input;
        break;
    case CMD_TAILNET:
        begin = hooks->tailnet_begin;
        input = hooks->tailnet_input;
        missing = "Tailnet provisioning unavailable";
        break;
    case CMD_MSH:
        begin = hooks->msh_begin;
        input = hooks->msh_input;
        missing = "MSH selection unavailable";
        break;
    default:
        return -EINVAL;
    }
    if (!begin || !input) {
        reply(console, "", missing);
        return -ENOTSUP;
    }
    if (!begin(console->hook_ctx, console)) {
        return -EPERM;
    }
    console->capture_input = input;
    return 0;
}

static const struct {
    const char *verb;
    enum board_net_command command;
    const char *argument;
} wifi_commands[] = {
    {"scan", BOARD_NET_WIFI_SCAN, NULL},
    {"connect", BOARD_NET_WIFI_CONNECT, "\"SSID\""},
    {"disconnect", BOARD_NET_WIFI_DISCONNECT, NULL},
    {"reconnect", BOARD_NET_WIFI_RECONNECT, NULL},
    {"status", BOARD_NET_WIFI_STATUS, NULL},
}, head_commands[] = {
    {"login-server", BOARD_NET_HEAD_URL, "<url>"},
    {"authkey", BOARD_NET_HEAD_KEY, NULL},
    {"up", BOARD_NET_HEAD_UP, NULL},
    {"down", BOARD_NET_HEAD_DOWN, NULL},
    {"status", BOARD_NET_HEAD_STATUS, NULL},
    {"peers", BOARD_NET_HEAD_PEERS, NULL},
    {"reconnect", BOARD_NET_HEAD_RECONNECT, NULL},
};

static void network_line(void *ctx, const char *line)
{
    reply(ctx, "", line);
}

static int network_request(board_console_t *c, const board_net_request_t *request)
{
    int rc = c->hooks && c->hooks->network_command ?
             c->hooks->network_command(c->hook_ctx, request, network_line, c) : -ENOTSUP;
    if (rc) {
        reply(c, "", rc == -EINVAL ? "Invalid network configuration" :
             rc == -EBUSY || rc == -EAGAIN ? "Network busy; try again" :
             rc == -ECANCELED && request->command == BOARD_NET_HEAD_KEY ?
                  "Login server changed; run headscale authkey again" :
             rc == -ENOENT ? "Network configuration missing" : "Network management unavailable");
    } else if (request->command != BOARD_NET_WIFI_STATUS && request->command != BOARD_NET_HEAD_STATUS &&
               request->command != BOARD_NET_HEAD_PEERS) {
        reply(c, "", "Network request queued");
    }
    return rc;
}

static void wipe(void *ptr, size_t n)
{
    volatile unsigned char *p = ptr;
    while (n--) *p++ = 0;
}

static void clear_secret(board_console_t *c)
{
    wipe(&c->secret_request, sizeof(c->secret_request));
    c->secret_limit = c->secret_used = 0;
    c->secret_invalid = false;
}

static bool network_secret(void *ctx, board_console_t *c, uint8_t byte)
{
    (void)ctx;
    const bool password = c->secret_request.command == BOARD_NET_WIFI_CONNECT;
    if (byte == 3 || byte == '\r' || byte == '\n') {
        (void)board_console_write(c, "\r\n");
        if (byte == 3) {
            reply(c, "", "Network input cancelled");
            c->last_result = -ECANCELED;
        } else if (c->secret_invalid || (password ? (c->secret_used && c->secret_used < 8) : !c->secret_used)) {
            reply(c, "", password ? "Enter 8 to 63 printable characters, or empty for an open AP" :
                  "Enter a nonempty PreAuthKey of at most 95 printable characters");
            c->last_result = -EINVAL;
        } else {
            c->last_result = network_request(c, &c->secret_request);
        }
        clear_secret(c);
        return true;
    }
    if (byte == '\b' || byte == 127) {
        if (c->secret_used) c->secret_request.value[--c->secret_used] = 0;
    } else if (byte < (password ? 32 : 33) || byte > 126 || c->secret_used == c->secret_limit) {
        c->secret_invalid = true; /* Discard through Enter or Ctrl+C, never give bytes to the editor. */
    } else {
        c->secret_request.value[c->secret_used++] = (char)byte;
    }
    return false;
}

static void remember_key_server(void *ctx, const char *server)
{
    board_net_request_t *request = ctx;
    const size_t len = strlen(server);
    if (len < sizeof(request->key_server)) memcpy(request->key_server, server, len + 1);
}

static int network_group(board_console_t *c, size_t argc, char **argv, bool has_control, bool legacy)
{
    if (legacy || !is_admin(c)) {
        reply(c, "", admin_required);
        return -EPERM;
    }
    const bool wifi = strcmp(argv[0], "wifi") == 0;
    const size_t count = wifi ? sizeof(wifi_commands) / sizeof(wifi_commands[0]) :
                                sizeof(head_commands) / sizeof(head_commands[0]);
    const bool help = !has_control && argc == 2 && strcmp(argv[1], "help") == 0;
    for (size_t i = 0; !has_control && i < count; ++i) {
        const char *verb = wifi ? wifi_commands[i].verb : head_commands[i].verb;
        const char *arg = wifi ? wifi_commands[i].argument : head_commands[i].argument;
        if (help) {
            char line[64];
            snprintf(line, sizeof(line), "%s %s%s%s", argv[0], verb, arg ? " " : "", arg ? arg : "");
            reply(c, "", line);
            continue;
        }
        if (argc != (arg ? 3U : 2U) || strcmp(argv[1], verb) != 0) continue;
        board_net_request_t request = {.command = wifi ? wifi_commands[i].command : head_commands[i].command};
        if (request.command == BOARD_NET_WIFI_CONNECT) {
            const size_t n = strlen(argv[2]);
            if (!n || n >= sizeof(request.ssid) || !valid_utf8(argv[2])) break;
            memcpy(request.ssid, argv[2], n + 1);
        } else if (request.command == BOARD_NET_HEAD_URL) {
            if (strlen(argv[2]) >= sizeof(request.value)) break;
            strcpy(request.value, argv[2]);
        }
        if (request.command == BOARD_NET_WIFI_CONNECT || request.command == BOARD_NET_HEAD_KEY) {
            if (!c->hooks || !c->hooks->network_command) return network_request(c, &request);
            const bool password = request.command == BOARD_NET_WIFI_CONNECT;
            if (!password) {
                const board_net_request_t target = {.command = BOARD_NET_HEAD_KEY_TARGET};
                const int rc = c->hooks->network_command(c->hook_ctx, &target, remember_key_server, &request);
                if (rc || !request.key_server[0]) {
                    reply(c, "", rc == -ENOENT ? "Set headscale login-server before headscale authkey" :
                                                "Could not read the Headscale login server");
                    return rc ? rc : -EIO;
                }
            }
            board_console_status_t status;
            snapshot_status(c, &status);
            c->secret_started_ms = status.uptime_ms;
            clear_secret(c);
            if (!board_console_write(c, password ? "Wi-Fi password (hidden, Enter for open AP): " :
                                                      "Headscale PreAuthKey (hidden): ")) {
                c->discard_capture_tail = true; /* The transport may have sent part of the prompt. */
                return -EIO;
            }
            c->secret_request = request;
            c->secret_limit = password ? 63 : 95;
            c->capture_input = network_secret;
            return 0;
        }
        return network_request(c, &request);
    }
    if (help) {
        reply(c, argv[0], " help");
        return 0;
    }
    reply(c, "Invalid network command; type ", wifi ? "wifi help" : "headscale help");
    return -EINVAL;
}

bool board_console_poll(board_console_t *c)
{
    if (c->capture_input == network_secret) {
        board_console_status_t status;
        snapshot_status(c, &status);
        if (status.uptime_ms - c->secret_started_ms >= SECRET_TIMEOUT_MS) {
            clear_secret(c);
            c->capture_input = NULL;
            c->discard_capture_tail = true;
            c->last_result = -ETIMEDOUT;
            reply(c, "\r\n", "Network input timed out; press Enter to return to the shell");
        }
    }
    return !c->failed;
}

static int execute(board_console_t *console, char *line, bool legacy_mode)
{
    char *argv[9];
    bool has_control = false;
    if (!*skip_spaces(line)) {
        return console->last_result;
    }
    size_t argc = tokenize(line, argv, sizeof(argv) / sizeof(argv[0]), &has_control);
    if (!argc) {
        reply(console, "", invalid);
        return -EINVAL;
    }
    if (argc == 1 && strcmp(argv[0], "help") == 0) {
        if (!legacy_mode) {
            reply(console, "Commands: ", has_gatt_control(console) ?
                  "ble, board, clear, headscale, help, history, resize, retval, wifi" : is_admin(console) ?
                  "board, clear, headscale, help, history, resize, retval, wifi" :
                  "board, clear, help, history, resize, retval");
        }
        board_help(console, legacy_mode);
        return 0;
    }
    if (!legacy_mode && !has_control && strcmp(argv[0], "resize") == 0) {
        return resize_terminal(console, argc, argv);
    }
    if (!legacy_mode && argc == 1 && !has_control) {
        if (strcmp(argv[0], "history") == 0) {
            show_history(console);
            return 0;
        }
        if (strcmp(argv[0], "clear") == 0) {
            board_console_write(console, "\x1b[H\x1b[2J");
            return 0;
        }
        if (strcmp(argv[0], "retval") == 0) {
            char value[16];
            snprintf(value, sizeof(value), "%d", console->last_result);
            reply(console, "", value);
            return 0;
        }
    }
    if (strcmp(argv[0], "ble") == 0) {
        if (legacy_mode || !has_gatt_control(console)) {
            reply(console, "", "BLE tunnel control requires physical USB");
            return -EPERM;
        }
        if (has_control) {
            reply(console, "", invalid);
            return -EINVAL;
        }
        return console->hooks->gatt_command(console, argc - 1, argv + 1);
    }
    if (argc > 4) {
        reply(console, "", invalid);
        return -EINVAL;
    }
    if (strcmp(argv[0], "wifi") == 0 || strcmp(argv[0], "headscale") == 0) {
        return network_group(console, argc, argv, has_control, legacy_mode);
    }
    if (strcmp(argv[0], "board") != 0) {
        reply(console, "", "Command not found; type help");
        return -ENOEXEC;
    }
    if (argc == 1 || (argc == 2 && help_word(argv[1]))) {
        board_help(console, legacy_mode);
        return 0;
    }
    const command_t *cmd = find_command(argv[1], strlen(argv[1]));
    if (!cmd) {
        reply(console, "", "Unknown board command; type board --help");
        return -ENOEXEC;
    }
    if (cmd->admin_only && (legacy_mode || !is_admin(console))) {
        reply(console, "", admin_required);
        return -EPERM;
    }
    if (has_control || (argc == 3 && !valid_utf8(argv[2]))) {
        reply(console, "", cmd->id == CMD_ECHO ? "Echo requires text without control characters" :
              "Arguments must not contain control characters");
        return -EINVAL;
    }
    if (argc == 3 && help_word(argv[2])) {
        reply(console, "", cmd->help);
        return 0;
    }
    if (argc != (cmd->argument ? 3U : 2U)) {
        reply(console, "Wrong number of arguments: board ", cmd->name);
        return -EINVAL;
    }
    switch (cmd->id) {
    case CMD_STATUS:
    case CMD_UPTIME:
    case CMD_NET:
        show_status(console, cmd->id);
        break;
    case CMD_VERSION: {
        const char *version = console->hooks && console->hooks->version ?
                              console->hooks->version(console->hook_ctx) : NULL;
        reply(console, "", version ? version : "BOARD esp32s3 ESP-IDF");
        break;
    }
    case CMD_PING:
        reply(console, "PONG ", argv[2]);
        break;
    case CMD_ECHO:
        reply(console, "ECHO ", argv[2]);
        break;
    case CMD_SET:
    case CMD_GET:
        return value_command(console, cmd->id == CMD_SET ? argv[2] : NULL);
    case CMD_PROVISION:
    case CMD_TAILNET:
    case CMD_MSH:
        return start_capture(console, cmd->id);
    case CMD_BLE:
        if (console->hooks && console->hooks->ble_arm_result) {
            return console->hooks->ble_arm_result(console->hook_ctx, console);
        }
        if (console->hooks && console->hooks->ble_arm) {
            console->hooks->ble_arm(console->hook_ctx, console);
            return 0;
        }
        reply(console, "", "BLE unavailable");
        return -ENOTSUP;
    }
    return 0;
}

bool board_console_legacy(board_console_t *console, const uint8_t *line, size_t len)
{
    if (console->failed || !len) {
        return !console->failed;
    }
    char command[BOARD_CONSOLE_LINE_SIZE];
    if (len >= sizeof(command)) {
        reply(console, "", invalid);
        return !console->failed;
    }
    for (size_t i = 0; i < len; ++i) {
        if (line[i] < 32 || line[i] == 127) {
            reply(console, "", invalid);
            return !console->failed;
        }
        command[i] = (char)line[i];
    }
    command[len] = '\0';
    if (!legacy_allowed(command)) {
        reply(console, "", unavailable);
    } else {
        execute(console, command, true);
    }
    return !console->failed;
}

static uint8_t utf8_length(uint8_t initial)
{
    if (initial < 0x80) {
        return 1;
    }
    if (initial >= 0xc2 && initial <= 0xdf) {
        return 2;
    }
    if (initial >= 0xe0 && initial <= 0xef) {
        return 3;
    }
    return initial >= 0xf0 && initial <= 0xf4 ? 4 : 0;
}

static bool continuation(uint8_t byte)
{
    return (byte & 0xc0) == 0x80;
}

/* Decode one bounded scalar; UINT32_MAX denotes invalid UTF-8. */
static uint32_t decode(const char *text, size_t len)
{
    const uint8_t first = (uint8_t)text[0];
    const uint8_t size = utf8_length(first);
    if (!size || size > len) {
        return UINT32_MAX;
    }
    if (size == 1) {
        return first;
    }
    uint32_t codepoint = first & (0x7fU >> size);
    for (uint8_t i = 1; i < size; ++i) {
        uint8_t byte = (uint8_t)text[i];
        if (!continuation(byte)) {
            return UINT32_MAX;
        }
        codepoint = (codepoint << 6) | (byte & 0x3fU);
    }
    if (codepoint < 0xa0 || (size == 3 && codepoint < 0x800) ||
        (size == 4 && codepoint < 0x10000) || codepoint > 0x10ffff ||
        (codepoint >= 0xd800 && codepoint <= 0xdfff)) {
        return UINT32_MAX;
    }
    return codepoint;
}

/* Approximate terminal widths for common combining and wide characters.
 * Editing is by scalar, not grapheme; display widths are terminal-dependent.
 */
static size_t columns(const char *text, size_t len)
{
    size_t width = 0;
    for (size_t i = 0; i < len;) {
        uint32_t c = decode(text + i, len - i);
        i += c == UINT32_MAX ? 1 : utf8_length((uint8_t)text[i]);
        if ((c >= 0x300 && c <= 0x36f) || (c >= 0xfe00 && c <= 0xfe0f) || c == 0x200d) {
            continue;
        }
        width += (c >= 0x1100 && c <= 0x115f) || (c >= 0x2e80 && c <= 0xa4cf) ||
                 (c >= 0xac00 && c <= 0xd7a3) || (c >= 0xf900 && c <= 0xfaff) ||
                 (c >= 0xfe10 && c <= 0xfe6f) || (c >= 0xff00 && c <= 0xff60) ||
                 (c >= 0xffe0 && c <= 0xffe6) || (c >= 0x1f300 && c <= 0x1faff) ||
                 (c >= 0x20000 && c <= 0x3fffd) ? 2U : 1U;
    }
    return width;
}

static void move_columns(board_console_t *console, size_t count, char direction)
{
    if (count) {
        char seq[16];
        snprintf(seq, sizeof(seq), "\x1b[%u%c", (unsigned int)count, direction);
        board_console_write(console, seq);
    }
}

struct display_pos {
    size_t row, column;
};

/* Emit CRLF on full rows so cursor bookkeeping does not depend on deferred
 * terminal auto-wrap. The same geometry is used to measure without output. */
static struct display_pos display_text(uint16_t terminal_width, struct display_pos pos,
                                       const char *text, size_t len, board_console_t *output)
{
    size_t start = 0;
    for (size_t i = 0; i < len;) {
        const size_t bytes = utf8_length((uint8_t)text[i]);
        const size_t width = columns(text + i, bytes);
        if (pos.column + width > terminal_width) {
            if (output) {
                write_bytes(output, text + start, i - start);
                board_console_write(output, "\r\n");
            }
            start = i;
            ++pos.row;
            pos.column = 0;
        }
        i += bytes;
        pos.column += width;
        if (pos.column == terminal_width) {
            if (output) {
                write_bytes(output, text + start, i - start);
                board_console_write(output, "\r\n");
            }
            start = i;
            ++pos.row;
            pos.column = 0;
        }
    }
    if (output) {
        write_bytes(output, text + start, len - start);
    }
    return pos;
}

static const struct display_pos prompt_end = {0, sizeof(BOARD_CONSOLE_PROMPT) - 1};

static struct display_pos cursor_pos(const board_console_t *console, size_t pos)
{
    return display_text(console->terminal_columns, prompt_end, console->line, pos, NULL);
}

static void position_cursor(board_console_t *console, struct display_pos from, struct display_pos to)
{
    if (from.row != to.row) {
        if (from.row > to.row) {
            move_columns(console, from.row - to.row, 'A');
        } else {
            move_columns(console, to.row - from.row, 'B');
        }
        move_columns(console, to.column + 1, 'G');
    } else if (from.column > to.column) {
        move_columns(console, from.column - to.column, 'D');
    } else if (from.column < to.column) {
        move_columns(console, to.column - from.column, 'C');
    }
}

static void print_editor_line(board_console_t *console)
{
    board_console_prompt(console);
    struct display_pos end = display_text(console->terminal_columns, prompt_end, console->line, console->len, console);
    position_cursor(console, end, cursor_pos(console, console->cursor));
}

static void redraw(board_console_t *console, struct display_pos prior)
{
    move_columns(console, prior.row, 'A');
    board_console_write(console, "\r\x1b[J");
    print_editor_line(console);
}

static void insert(board_console_t *console, const char *text, size_t len)
{
    if (len > sizeof(console->line) - 1 - console->len) {
        if (!console->oversized) {
            board_console_write(console, "\a");
        }
        console->oversized = true;
        return;
    }
    const uint16_t old_cursor = console->cursor;
    const size_t tail = console->len - old_cursor;
    const struct display_pos from = cursor_pos(console, old_cursor);
    memmove(console->line + old_cursor + len, console->line + old_cursor, tail);
    memcpy(console->line + old_cursor, text, len);
    console->cursor += (uint16_t)len;
    console->len += (uint16_t)len;
    struct display_pos end = display_text(console->terminal_columns, from, console->line + old_cursor, len + tail, console);
    position_cursor(console, end, cursor_pos(console, console->cursor));
}

static uint16_t previous_character(const char *text, uint16_t pos)
{
    if (pos) {
        while (--pos && continuation((uint8_t)text[pos])) {
        }
    }
    return pos;
}

static uint16_t next_character(const board_console_t *console)
{
    return console->cursor < console->len ?
           console->cursor + utf8_length((uint8_t)console->line[console->cursor]) : console->len;
}

static void move_cursor(board_console_t *console, uint16_t to)
{
    position_cursor(console, cursor_pos(console, console->cursor), cursor_pos(console, to));
    console->cursor = to;
}

static void erase(board_console_t *console, uint16_t from, uint16_t to)
{
    if (to <= from) {
        return;
    }
    move_cursor(console, from);
    const struct display_pos pos = cursor_pos(console, from);
    size_t tail = console->len - to;
    memmove(console->line + from, console->line + to, tail);
    console->len = (uint16_t)(console->len - (to - from));
    console->oversized = false;
    board_console_write(console, "\x1b[J");
    struct display_pos end = display_text(console->terminal_columns, pos, console->line + from, tail, console);
    position_cursor(console, end, pos);
}

/* Packed NUL-terminated records from oldest to newest. History walking starts
 * at the end sentinel and preserves the original in-progress line as a draft.
 */
static uint16_t previous_history(const board_console_t *console, uint16_t pos)
{
    if (pos) {
        --pos;
        while (pos && console->history[pos - 1]) {
            --pos;
        }
    }
    return pos;
}

static void remember(board_console_t *console)
{
    const char *text = console->line;
    const size_t bytes = (size_t)console->len + 1;
    if (!*skip_spaces(text)) {
        return;
    }
    if (console->history_used &&
        strcmp(console->history + previous_history(console, console->history_used), text) == 0) {
        return;
    }
    uint16_t discard = 0;
    while (bytes + console->history_used - discard > sizeof(console->history)) {
        discard += (uint16_t)(strlen(console->history + discard) + 1);
    }
    if (discard) {
        console->history_used -= discard;
        memmove(console->history, console->history + discard, console->history_used);
    }
    memcpy(console->history + console->history_used, text, bytes);
    console->history_used += (uint16_t)bytes;
}

static void history_move(board_console_t *console, bool older)
{
    if (older && console->history_pos == 0) {
        return;
    }
    if (!older && console->history_pos == console->history_used) {
        return;
    }
    if (console->history_pos == console->history_used) {
        memcpy(console->draft, console->line, console->len);
        console->draft[console->len] = '\0';
        console->draft_cursor = console->cursor;
    }
    if (older) {
        console->history_pos = previous_history(console, console->history_pos);
    } else {
        console->history_pos += (uint16_t)(strlen(console->history + console->history_pos) + 1);
    }
    const struct display_pos prior = cursor_pos(console, console->cursor);
    const bool draft = console->history_pos == console->history_used;
    const char *text = draft ? console->draft : console->history + console->history_pos;
    console->len = (uint16_t)strlen(text);
    memcpy(console->line, text, console->len + 1U);
    console->cursor = draft ? console->draft_cursor : console->len;
    redraw(console, prior);
}

static void show_history(board_console_t *console)
{
    unsigned int number = 1;
    for (size_t at = 0; at < console->history_used; ++number) {
        char prefix[12];
        snprintf(prefix, sizeof(prefix), "%u: ", number);
        const char *text = console->history + at;
        reply(console, prefix, text);
        at += strlen(text) + 1;
    }
}

static const char *const roots[] = {
    "ble", "board", "clear", "headscale", "help", "history", "resize", "retval", "wifi"
};

static void complete(board_console_t *console)
{
    if (console->oversized || (console->cursor < console->len &&
                               console->line[console->cursor] != ' ')) {
        return;
    }
    size_t start = 0;
    while (start < console->cursor && console->line[start] == ' ') {
        ++start;
    }
    enum { ROOT, BOARD, WIFI, HEADSCALE, GATT } group = ROOT;
    size_t word_end = start;
    while (word_end < console->cursor && console->line[word_end] != ' ') {
        ++word_end;
    }
    if (word_end < console->cursor) {
        const char *word = console->line + start;
        const size_t len = word_end - start;
        if (word_is(word, len, "board")) group = BOARD;
        else if (word_is(word, len, "wifi")) group = WIFI;
        else if (word_is(word, len, "headscale")) group = HEADSCALE;
        else if (word_is(word, len, "ble") && has_gatt_control(console)) group = GATT;
        else return;
        if ((group == WIFI || group == HEADSCALE) && !is_admin(console)) return;
        start = word_end;
        while (start < console->cursor && console->line[start] == ' ') {
            ++start;
        }
    }

    const size_t wifi_count = sizeof(wifi_commands) / sizeof(wifi_commands[0]);
    const size_t head_count = sizeof(head_commands) / sizeof(head_commands[0]);
    const size_t gatt_count = sizeof(gatt_verbs) / sizeof(gatt_verbs[0]);
    const size_t total = group == GATT ? gatt_count : group == BOARD ? COMMAND_COUNT :
                         group == WIFI ? wifi_count + 1 :
                         group == HEADSCALE ? head_count + 1 :
                         sizeof(roots) / sizeof(roots[0]);
    /* The sum is a compile-time upper bound for every candidate group. */
    const char *matches[COMMAND_COUNT + sizeof(roots) / sizeof(roots[0]) +
                        sizeof(wifi_commands) / sizeof(wifi_commands[0]) +
                        sizeof(head_commands) / sizeof(head_commands[0]) +
                        sizeof(gatt_verbs) / sizeof(gatt_verbs[0]) + 1];
    size_t count = 0;
    const size_t prefix = console->cursor - start;
    for (size_t i = 0; i < total; ++i) {
        const char *name;
        if (group == GATT) {
            name = gatt_verbs[i];
        } else if (group == BOARD) {
            if (commands[i].admin_only && !is_admin(console)) continue;
            name = commands[i].name;
        } else if (group == WIFI) {
            name = i == wifi_count ? "help" : wifi_commands[i].verb;
        } else if (group == HEADSCALE) {
            name = i == head_count ? "help" : head_commands[i].verb;
        } else {
            name = roots[i];
            if (strcmp(name, "ble") == 0 && !has_gatt_control(console)) continue;
            if (!is_admin(console) &&
                (strcmp(name, "wifi") == 0 || strcmp(name, "headscale") == 0)) continue;
        }
        if (prefix <= strlen(name) && memcmp(console->line + start, name, prefix) == 0) {
            matches[count++] = name;
        }
    }
    if (count == 0) {
        return;
    }
    if (count == 1) {
        char suffix[16];
        const size_t len = strlen(matches[0]) - prefix;
        memcpy(suffix, matches[0] + prefix, len);
        suffix[len] = ' ';
        insert(console, suffix, len + (console->cursor == console->len ? 1U : 0U));
        return;
    }
    position_cursor(console, cursor_pos(console, console->cursor), cursor_pos(console, console->len));
    board_console_write(console, "\r\n");
    for (size_t i = 0; i < count; ++i) {
        board_console_write(console, "  ");
        board_console_write(console, matches[i]);
    }
    board_console_write(console, "\r\n");
    print_editor_line(console);
}

static void reset_line(board_console_t *console)
{
    console->len = console->cursor = 0;
    console->history_pos = console->history_used;
    console->draft[0] = '\0';
    console->oversized = false;
}

static void submit(board_console_t *console)
{
    move_cursor(console, console->len);
    board_console_write(console, "\r\n");
    console->line[console->len] = '\0';
    if (console->oversized) {
        reply(console, "", invalid);
        console->last_result = -EMSGSIZE;
    } else if (!console->failed) {
        remember(console);
        console->last_result = execute(console, console->line, false);
    }
    reset_line(console);
    if (!console->capture_input && !console->discard_capture_tail) {
        board_console_prompt(console);
    }
}

static void navigation_key(board_console_t *console, uint8_t key)
{
    switch (key) {
    case 'A': history_move(console, true); break;
    case 'B': history_move(console, false); break;
    case 'C': move_cursor(console, next_character(console)); break;
    case 'D': move_cursor(console, previous_character(console->line, console->cursor)); break;
    case 'H': move_cursor(console, 0); break;
    case 'F': move_cursor(console, console->len); break;
    default: break;
    }
}

enum { ESC_NONE, ESC_PREFIX, ESC_CSI, ESC_SS3 };

static void apply_cursor_report(board_console_t *console)
{
    if (!console->resize_pending || !console->csi_separator || console->csi_extra ||
        !console->csi_row || console->csi_parameter <= prompt_end.column) {
        return;
    }
    console->resize_pending = false;
    board_console_status_t status;
    snapshot_status(console, &status);
    if (!console->len && status.uptime_ms - console->resize_started_ms <= RESIZE_REPLY_MS) {
        const uint16_t cols = console->csi_parameter;
        console->terminal_columns = cols > MAX_TERMINAL_COLUMNS ? MAX_TERMINAL_COLUMNS : cols;
    }
}

static bool escape_byte(board_console_t *console, uint8_t byte)
{
    if (byte == 27) {
        console->escape = ESC_PREFIX;
        return true;
    }
    if (console->escape == ESC_NONE) {
        return false;
    }
    if (byte < 32 || byte == 127) {
        console->escape = ESC_NONE;
        return false;
    }
    if (console->escape == ESC_PREFIX) {
        console->escape = byte == '[' ? ESC_CSI : byte == 'O' ? ESC_SS3 : ESC_NONE;
        console->csi_parameter = 0;
        console->csi_row = 0;
        console->csi_digits = 0;
        console->csi_separator = false;
        console->csi_extra = false;
    } else if (console->escape == ESC_SS3) {
        console->escape = ESC_NONE;
        navigation_key(console, byte);
    } else if (byte >= 0x40 && byte <= 0x7e) {
        console->escape = ESC_NONE;
        if (byte == 'R') {
            apply_cursor_report(console);
        } else if (byte == '~' && console->csi_digits == 1 && !console->csi_separator && !console->csi_extra) {
            switch (console->csi_parameter) {
            case 1: case 7: navigation_key(console, 'H'); break;
            case 4: case 8: navigation_key(console, 'F'); break;
            case 3: erase(console, console->cursor, next_character(console)); break;
            default: break;
            }
        } else if (!console->csi_digits && !console->csi_separator && !console->csi_extra) {
            navigation_key(console, byte);
        }
    } else if (!console->csi_extra && byte >= '0' && byte <= '9' && console->csi_digits < 3) {
        console->csi_parameter = (uint16_t)(10U * console->csi_parameter + (byte - '0'));
        ++console->csi_digits;
    } else if (!console->csi_extra && byte == ';' && !console->csi_separator && console->csi_digits) {
        console->csi_row = console->csi_parameter;
        console->csi_parameter = 0;
        console->csi_digits = 0;
        console->csi_separator = true;
    } else {
        console->csi_extra = true;
    }
    return true;
}

static void editor_byte(board_console_t *console, uint8_t byte)
{
    if (console->utf8_used) {
        if (continuation(byte)) {
            console->utf8[console->utf8_used++] = (char)byte;
            if (console->utf8_used == console->utf8_needed) {
                if (decode(console->utf8, console->utf8_used) != UINT32_MAX) {
                    insert(console, console->utf8, console->utf8_used);
                }
                console->utf8_used = 0;
            }
            return;
        }
        console->utf8_used = 0;
    }
    if (escape_byte(console, byte)) {
        return;
    }
    console->resize_pending = false; /* An interactive edit takes precedence over a late reply. */
    switch (byte) {
    case '\r': case '\n': submit(console); break;
    case '\b': case 127:
        erase(console, previous_character(console->line, console->cursor), console->cursor);
        break;
    case '\t': complete(console); break;
    case 1: navigation_key(console, 'H'); break;  /* Ctrl+A */
    case 2: navigation_key(console, 'D'); break;  /* Ctrl+B */
    case 3: reset_line(console); reply(console, "", "^C"); board_console_prompt(console); break;
    case 4: erase(console, console->cursor, next_character(console)); break;
    case 5: navigation_key(console, 'F'); break;  /* Ctrl+E */
    case 6: navigation_key(console, 'C'); break;  /* Ctrl+F */
    case 11: erase(console, console->cursor, console->len); break;
    case 12: board_console_write(console, "\x1b[H\x1b[2J"); print_editor_line(console); break;
    case 14: history_move(console, false); break;
    case 16: history_move(console, true); break;
    case 21: {
        struct display_pos prior = cursor_pos(console, console->cursor);
        reset_line(console);
        redraw(console, prior);
        break;
    }
    default:
        if (byte >= 32 && byte < 127) {
            const char ch = (char)byte;
            insert(console, &ch, 1);
        } else if (byte >= 0x80 && utf8_length(byte)) {
            console->utf8_needed = utf8_length(byte);
            console->utf8[0] = (char)byte;
            console->utf8_used = 1;
        }
        break;
    }
}

bool board_console_feed(board_console_t *console, const uint8_t *data, size_t len)
{
    (void)board_console_poll(console);
    for (size_t i = 0; i < len && !console->failed; ++i) {
        const uint8_t byte = data[i];
        const uint8_t previous = console->previous_eol;
        console->previous_eol = 0;
        if (previous == '\r' && byte == '\n') {
            continue;
        }
        if (console->capture_input || console->discard_capture_tail) {
            const bool delimiter = byte == '\r' || byte == '\n' || byte == 3;
            if (console->capture_input && console->capture_input(console->hook_ctx, console, byte)) {
                console->capture_input = NULL;
                console->discard_capture_tail = !delimiter;
            }
            if (!console->capture_input && delimiter) {
                console->discard_capture_tail = false;
                console->previous_eol = byte == '\r' ? '\r' : 0;
                board_console_prompt(console);
            }
        } else {
            console->previous_eol = byte == '\r' ? '\r' : 0;
            editor_byte(console, byte);
        }
    }
    return !console->failed;
}
