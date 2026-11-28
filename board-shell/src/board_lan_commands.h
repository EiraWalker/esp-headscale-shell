/* SPDX-License-Identifier: Apache-2.0 */
#ifndef BOARD_LAN_COMMANDS_H
#define BOARD_LAN_COMMANDS_H

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#define BOARD_LAN_MAX_LINE 192
#define BOARD_LAN_TERMINAL_REQUEST ":terminal-v1"
#define BOARD_LAN_TERMINAL_ACK "ZEPHYR TERMINAL 1\r\n"

struct board_lan_line {
	char text[BOARD_LAN_MAX_LINE];
	size_t used;
	bool invalid;
	bool saw_cr;
};

enum board_lan_line_result {
	BOARD_LAN_MORE,
	BOARD_LAN_EMPTY,
	BOARD_LAN_LINE,
	BOARD_LAN_INVALID,
	BOARD_LAN_TERMINAL,
};

/* Legacy commands ignore CR; the upgrade requires a byte-exact request plus LF. */
static inline enum board_lan_line_result board_lan_parse_byte(struct board_lan_line *line,
							     uint8_t byte)
{
	enum board_lan_line_result result;

	if (byte == '\r') {
		line->saw_cr = true;
		return BOARD_LAN_MORE;
	}
	if (byte != '\n') {
		if (byte < 32 || byte == 127 || line->used == sizeof(line->text) - 1) {
			line->invalid = true;
		} else {
			line->text[line->used++] = byte;
		}
		return BOARD_LAN_MORE;
	}

	line->text[line->used] = '\0';
	if (line->invalid) {
		result = BOARD_LAN_INVALID;
	} else if (!line->saw_cr && strcmp(line->text, BOARD_LAN_TERMINAL_REQUEST) == 0) {
		result = BOARD_LAN_TERMINAL;
	} else {
		result = line->used ? BOARD_LAN_LINE : BOARD_LAN_EMPTY;
	}
	line->used = 0;
	line->invalid = false;
	line->saw_cr = false;
	return result;
}

/* Shared by the board command registry and the authenticated LAN line console. */
#define BOARD_LAN_COMMANDS(X)                                                                \
	X(status, "Show uptime and LAN address", cmd_status, 1)                              \
	X(ping, "Echo a token with a PONG prefix", cmd_ping, 2)                              \
	X(set, "Set volatile text (one quoted argument)", cmd_set, 2)                       \
	X(get, "Get volatile text", cmd_get, 1)                                             \
	X(version, "Show board target and Zephyr release", cmd_version, 1)                  \
	X(uptime, "Show milliseconds since boot", cmd_uptime, 1)                            \
	X(echo, "Print one text argument (quote spaces)", cmd_board_echo, 2)                 \
	X(net, "Show LAN IPv4 and provisioning progress (no credentials)", cmd_net, 1)

/* Match only literal command words; leave argument parsing to Zephyr. */
static inline const char *board_lan_command(const char *line)
{
#define WORD(name, help, handler, argc) #name,
	static const char *const names[] = {BOARD_LAN_COMMANDS(WORD)};
#undef WORD
	const char *first = line + strspn(line, " ");
	size_t first_len = strcspn(first, " ");

	if (((first_len == 4 && memcmp(first, "help", 4) == 0) ||
	     (first_len == 5 && memcmp(first, "board", 5) == 0)) &&
	    first[first_len + strspn(first + first_len, " ")] == '\0') {
		return "board --help";
	}
	if (strncmp(first, "board ", 6) != 0) {
		return NULL;
	}

	const char *verb = first + 6 + strspn(first + 6, " ");
	size_t len = strcspn(verb, " ");

	if (((len == 2 && memcmp(verb, "-h", 2) == 0) ||
	     (len == 6 && memcmp(verb, "--help", 6) == 0)) &&
	    verb[len + strspn(verb + len, " ")] == '\0') {
		return "board --help";
	}
	for (size_t i = 0; i < sizeof(names) / sizeof(*names); i++) {
		if (strlen(names[i]) == len && memcmp(verb, names[i], len) == 0) {
			return first;
		}
	}
	return NULL;
}

#endif /* BOARD_LAN_COMMANDS_H */
