/* SPDX-License-Identifier: Apache-2.0 */
#ifndef BOARD_SHELL_COMPLETION_LAYOUT_H_
#define BOARD_SHELL_COMPLETION_LAYOUT_H_

#include <stddef.h>

/* Keep listing one option per row when a full cell cannot fit. */
static inline size_t shell_completion_columns(size_t width, size_t indent, size_t cell_width)
{
	if (width <= indent || cell_width == 0U) {
		return 1U;
	}

	size_t columns = (width - indent) / cell_width;

	return columns > 0U ? columns : 1U;
}

#endif /* BOARD_SHELL_COMPLETION_LAYOUT_H_ */
