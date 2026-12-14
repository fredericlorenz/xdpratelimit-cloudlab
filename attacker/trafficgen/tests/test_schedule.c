// SPDX-License-Identifier: GPL-2.0
#include <assert.h>
#include <stddef.h>

#include "tx_internal.h"

int main(void) {
	const size_t blocked[] = { 0, 0, 0, 1, 1, 1, 2, 2, 2 };
	const size_t interleaved[] = { 0, 1, 2, 0, 1, 2, 0, 1, 2 };

	for (size_t i = 0; i < 9; i++) {
		assert(scheduled_tuple_index(i, 3, 3, 0) == blocked[i]);
		assert(scheduled_tuple_index(i, 3, 3, 1) == interleaved[i]);
	}
	return 0;
}
