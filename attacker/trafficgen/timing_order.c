// SPDX-License-Identifier: GPL-2.0
#include <stdlib.h>

#include "timing_internal.h"

static uint64_t xorshift64_next(uint64_t *state) {
	uint64_t value = *state;

	// Marsaglia's (13, 7, 17) shifts. A zero state stays zero.
	value ^= value << 13;
	value ^= value >> 7;
	value ^= value << 17;
	*state = value;

	return value;
}

void randomized_classes(uint8_t *classes, uint32_t trials, uint64_t seed, int paired_trials) {
	uint32_t same_trials = (trials + 1) / 2;
	uint64_t state = seed;

	if (paired_trials) {
		for (uint32_t i = 0; i < trials; i += 2) {
			uint8_t same_first = (uint8_t)(xorshift64_next(&state) & 1);

			classes[i] = same_first;
			classes[i + 1] = !same_first;
		}
		return;
	}

	for (uint32_t i = 0; i < trials; i++)
		classes[i] = i < same_trials;

	for (uint32_t i = trials - 1; i > 0; i--) {
		uint32_t other = (uint32_t)(xorshift64_next(&state) % (i + 1));
		uint8_t temporary = classes[i];

		classes[i] = classes[other];
		classes[other] = temporary;
	}
}

static uint64_t splitmix64_next(uint64_t *state) {
	// Unlike xorshift64, nearby seeds give unrelated orders.
	uint64_t value = (*state += 0x9e3779b97f4a7c15ULL);

	value = (value ^ (value >> 30)) * 0xbf58476d1ce4e5b9ULL;
	value = (value ^ (value >> 27)) * 0x94d049bb133111ebULL;
	return value ^ (value >> 31);
}

// Seed 0 preserves index order for reproducibility. Other seeds shuffle
// candidate indices uniformly.
void candidate_order(uint32_t *order, uint32_t trials, uint64_t order_seed) {
	uint64_t state = order_seed;

	for (uint32_t i = 0; i < trials; i++)
		order[i] = i;

	if (order_seed == 0 || trials < 2)
		return;

	for (uint32_t i = trials - 1; i > 0; i--) {
		uint64_t bound = (uint64_t)i + 1;
		uint64_t limit = UINT64_MAX - UINT64_MAX % bound;
		uint64_t value;
		uint32_t other;
		uint32_t temporary;

		do
			value = splitmix64_next(&state);
		while (value >= limit);

		other = (uint32_t)(value % bound);
		temporary = order[i];
		order[i] = order[other];
		order[other] = temporary;
	}
}

// Sequential passes measure the whole pool once per pass, each pass in its own order. Adjacent
// passes measure each candidate passes times in a row, while its map entry certainly still exists.
int build_trial_order(uint32_t *order, uint32_t pool, uint32_t passes, int adjacent_passes,
		uint64_t order_seed) {
	uint32_t *permutation = calloc(pool, sizeof(*permutation));

	if (!permutation)
		return -1;

	for (uint32_t pass = 0; pass < passes; pass++) {
		uint64_t seed = order_seed;

		// Seed 0 keeps index order in every pass. Wrapping skips 0 so later passes stay shuffled.
		if (!adjacent_passes && seed) {
			seed += pass;
			if (!seed)
				seed = 1;
		}

		if (pass == 0 || !adjacent_passes)
			candidate_order(permutation, pool, seed);

		for (uint32_t index = 0; index < pool; index++) {
			size_t position = adjacent_passes ? (size_t)index * passes + pass :
												(size_t)pass * pool + index;

			order[position] = permutation[index];
		}
	}

	free(permutation);

	return 0;
}
