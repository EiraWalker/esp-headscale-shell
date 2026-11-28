/* SPDX-License-Identifier: Apache-2.0 */
#include <assert.h>
#include <stdio.h>

#include "shell_completion_layout.h"

int main(void)
{
	/* Indent: two cells; padded option: ten cells. No division or layout I/O in the test. */
	assert(shell_completion_columns(0, 2, 10) == 1);
	assert(shell_completion_columns(1, 2, 10) == 1);
	assert(shell_completion_columns(2, 2, 10) == 1);
	assert(shell_completion_columns(11, 2, 10) == 1);
	assert(shell_completion_columns(12, 2, 10) == 1);
	assert(shell_completion_columns(21, 2, 10) == 1);
	assert(shell_completion_columns(22, 2, 10) == 2);
	assert(shell_completion_columns(80, 2, 10) == 7);
	assert(shell_completion_columns(80, 2, 0) == 1);
	puts("Completion layout: PASS");
	return 0;
}
