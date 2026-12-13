// SPDX-License-Identifier: GPL-2.0
#ifndef TIMING_INTERNAL_H
#define TIMING_INTERNAL_H

#include "tx_internal.h"

struct timing_probe_payload {
	uint32_t magic_be;
	uint32_t sequence_be;
	uint32_t trial_be;
	uint32_t phase_be;
};

// Pre-send time on both clocks. The monotonic clock drives deadlines and user
// RTTs. The realtime clock matches SO_TIMESTAMPNS receive timestamps.
struct probe_time {
	uint64_t monotonic_ns;
	uint64_t realtime_ns;
};

struct probe_rtt {
	uint64_t user_ns;   // Pre-send timestamp to return from recvmsg()
	uint64_t kernel_ns; // Pre-send timestamp to kernel receipt. 0 if unavailable
};

// State shared by the steps of one timing-oracle run
struct timing_run {
	const struct tg_options *opts;
	struct tx_context tx;
	int probe_sock;
	uint32_t sequence; // Next probe sequence number
	size_t burst_tuples; // Keys in one burst
	size_t burst_packets; // Packets in one burst
};

int open_probe_socket(const struct tg_options *opts, const struct flow_tuple *probe);

int receive_matching_probe(int sock, const struct timing_probe_payload *expected,
		uint32_t timeout_ms, const struct probe_time *started, struct probe_rtt *rtt);

int measure_probe(int sock, uint32_t sequence, uint32_t trial, uint32_t phase, uint32_t timeout_ms,
		struct probe_rtt *rtt, struct probe_time *started_out);

int start_probe(int sock, uint32_t sequence, uint32_t trial, uint32_t phase,
		struct timing_probe_payload *payload, struct probe_time *started);

// Waits until timeout_ms after the last probe started. The caller zeroes received.
// kernel_rtts_ns may be NULL. Returns the number of matched probes or -1 on error.
int receive_probe_batch(int sock, const struct timing_probe_payload *expected,
		const struct probe_time *started, uint32_t count, uint32_t timeout_ms, uint64_t *rtts_ns,
		uint64_t *kernel_rtts_ns, uint8_t *received);

uint64_t xorshift64_next(uint64_t *state);

// Requires trials > 0 and a nonzero seed. Paired trials also require an even count.
void randomized_classes(uint8_t *classes, uint32_t trials, uint64_t seed, int paired_trials);

void candidate_order(uint32_t *order, uint32_t trials, uint64_t order_seed);

// Maps each trial position to the candidate measured there. order has passes * pool entries.
// Returns -1 if allocation fails.
int build_trial_order(uint32_t *order, uint32_t pool, uint32_t passes, int adjacent_passes,
		uint64_t order_seed);

int warm_up_timing_probe(struct timing_run *run, uint32_t probes);

int measure_trial_baseline(struct timing_run *run, uint32_t trial, struct timing_sample *sample);

int run_loaded_trial(struct timing_run *run, const struct flow_tuple *burst, uint32_t trial,
		struct timing_sample *sample);

#endif
