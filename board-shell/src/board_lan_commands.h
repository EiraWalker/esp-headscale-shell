/* SPDX-License-Identifier: Apache-2.0 */
#ifndef BOARD_LAN_COMMANDS_H
#define BOARD_LAN_COMMANDS_H

#include <string.h>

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

	if (strncmp(first, "help", 4) == 0 && first[4 + strspn(first + 4, " ")] == '\0') {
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
