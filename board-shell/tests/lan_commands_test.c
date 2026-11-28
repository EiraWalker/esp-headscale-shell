/* SPDX-License-Identifier: Apache-2.0 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "board_lan_commands.h"

static int check_line_protocol(void)
{
	static const struct {
		const char *prefix;
		size_t prefix_len;
		const char *tail;
		enum board_lan_line_result expected;
	} cases[] = {
		{ ":ter", 4, "minal-v1\n\x1b[A\t\r\b", BOARD_LAN_TERMINAL },
		{ "", 0, ":terminal-v1\n", BOARD_LAN_TERMINAL },
		{ ":terminal-v1", 12, "\r\n", BOARD_LAN_LINE },
		{ ":ter\r", 5, "minal-v1\n", BOARD_LAN_LINE },
		{ " :ter", 5, "minal-v1\n", BOARD_LAN_LINE },
		{ ":terminal-v1", 12, " \n", BOARD_LAN_LINE },
		{ ":terminal-v1\0", 13, "\n", BOARD_LAN_INVALID },
		{ "", 0, "board status\r\n", BOARD_LAN_LINE },
		{ "", 0, "\r\n", BOARD_LAN_EMPTY },
	};

	for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
		struct board_lan_line line = {0};
		enum board_lan_line_result result = BOARD_LAN_MORE;
		const char *p = cases[i].tail;

		for (size_t j = 0; j < cases[i].prefix_len; j++) {
			if (board_lan_parse_byte(&line, cases[i].prefix[j]) != BOARD_LAN_MORE) {
				return EXIT_FAILURE;
			}
		}
		while (*p && result == BOARD_LAN_MORE) {
			result = board_lan_parse_byte(&line, *p++);
		}
		if (result != cases[i].expected || (i == 0 && strcmp(p, "\x1b[A\t\r\b"))) {
			fprintf(stderr, "Wrong line result or unread suffix in case %zu\n", i);
			return EXIT_FAILURE;
		}
	}
	struct board_lan_line line = {0};

	for (size_t i = 0; i < BOARD_LAN_MAX_LINE; i++) {
		if (board_lan_parse_byte(&line, 'x') != BOARD_LAN_MORE) {
			return EXIT_FAILURE;
		}
	}
	if (board_lan_parse_byte(&line, '\n') != BOARD_LAN_INVALID ||
	    board_lan_parse_byte(&line, '\n') != BOARD_LAN_EMPTY) {
		return EXIT_FAILURE;
	}
	puts("LAN protocol: exact upgrade, unread suffix, legacy CRLF, and oversized reset passed");
	return EXIT_SUCCESS;
}

int main(void)
{
	static const struct {
		const char *input;
		const char *expected;
	} cases[] = {
		{ "board status", "board status" },
		{ "board ping token", "board ping token" },
		{ "board set \"a b\"", "board set \"a b\"" },
		{ "board get", "board get" },
		{ "board version", "board version" },
		{ "board uptime", "board uptime" },
		{ "board net", "board net" },
		{ "board echo \"a b\"", "board echo \"a b\"" },
		{ "board echo \"? *\"", "board echo \"? *\"" },
		{ "board echo -h", "board echo -h" },
		{ "  board  net  ", "board  net  " },
		{ "help", "board --help" },
		{ "  help  ", "board --help" },
		{ "board -h", "board --help" },
		{ "board --help", "board --help" },
		{ "board provision", NULL },
		{ "board provision -h", NULL },
		{ "board prov*", NULL },
		{ "board \"provision\"", NULL },
		{ "board provi\\sion", NULL },
		{ "board 'version'", NULL },
		{ "board ver*", NULL },
		{ "board versioned", NULL },
		{ "board\tversion", NULL },
		{ "board version;", NULL },
		{ "boards version", NULL },
		{ "history", NULL },
		{ "shell echo off", NULL },
		{ "clear", NULL },
		{ "resize", NULL },
		{ "net iface", NULL },
		{ "help board provision", NULL },
		{ "board --help provision", NULL },
		{ "board", "board --help" },
		{ "  board  ", "board --help" },
		{ "", NULL },
	};

	for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
		const char *got = board_lan_command(cases[i].input);
		const char *expected = cases[i].expected;

		if ((got == NULL) != (expected == NULL) || (got && strcmp(got, expected))) {
			fprintf(stderr, "Unexpected dispatch for <%s>: %s\n", cases[i].input,
				got ? got : "(rejected)");
			return EXIT_FAILURE;
		}
	}
	printf("LAN command policy: %zu cases passed\n", sizeof(cases) / sizeof(*cases));
	return check_line_protocol();
}
