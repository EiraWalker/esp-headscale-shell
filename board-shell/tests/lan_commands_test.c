/* SPDX-License-Identifier: Apache-2.0 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "board_lan_commands.h"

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
		{ "board", NULL },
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
	return EXIT_SUCCESS;
}
