// SPDX-License-Identifier: GPL-2.0
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "timing_internal.h"

#define TIMING_WARMUP_PROBES 5

static void sleep_ms(uint32_t milliseconds) {
	struct timespec delay = {
		.tv_sec = milliseconds / 1000,
		.tv_nsec = (long)(milliseconds % 1000) * 1000000L,
	};

	while (nanosleep(&delay, &delay) != 0 && errno == EINTR) {
	}
}

// Tuples in one comparison queue's block. With fresh keys, every trial has its own keys.
static size_t tuples_per_queue(const struct tg_options *opts, size_t burst_tuples) {
	return burst_tuples * (opts->timing.fresh_keys ? opts->timing.trials : 1);
}

static void initialize_timing_result(const struct tg_options *opts, const struct flow_tuple *probe,
		const struct timing_bursts *bursts, struct timing_result *result) {
	size_t block = tuples_per_queue(opts, bursts->tuples_per_trial);

	memset(result, 0, sizeof(*result));
	result->probe_queue = probe->predicted_queue;
	result->comparison_queue_count = bursts->other_queue_count;
	for (uint32_t queue = 0; queue < bursts->other_queue_count; queue++)
		result->comparison_queues[queue] = bursts->other_queues[queue * block].predicted_queue;

	result->comparison_queue = bursts->other_queue_count ? result->comparison_queues[0] :
														   TG_QUEUE_UNKNOWN;

	result->trials = opts->timing.trials * opts->timing.passes;
	result->passes = opts->timing.passes;
	result->adjacent_passes = opts->timing.adjacent_passes;
	result->loaded_probes = opts->timing.loaded_probes;
	result->burst_keys = (uint32_t)bursts->tuples_per_trial;
	result->packets_per_key = opts->pkts_per_key;
	result->seed = opts->timing.seed;
	result->fresh_keys = opts->timing.fresh_keys;
	result->paired_trials = opts->timing.paired_trials;
	result->blind_candidates = opts->timing.blind_candidates;
	result->order_seed = opts->timing.order_seed;
	result->prefill_keys = opts->timing.prefill_keys;
	result->probe_at_end = opts->timing.probe_at_end;
	result->warmup_packets = TIMING_WARMUP_PROBES;
	result->probe_packets_per_trial = 2 + opts->timing.loaded_probes;
}

// Sends one packet per prefill key before any measurement, so that every measured candidate meets
// a full LRU map instead of free entries early on.
static int prefill_limiter_map(struct timing_run *run, const struct flow_tuple *prefill,
		struct timing_result *result) {
	uint32_t keys = run->opts->timing.prefill_keys;
	ssize_t sent;

	if (!keys)
		return 0;

	result->prefill_started_ns = monotonic_ns();
	sent = send_sequence(&run->tx, prefill, keys, 1, 0);
	result->prefill_finished_ns = monotonic_ns();
	if (sent < 0 || (size_t)sent != keys) {
		fprintf(stderr, "Timing map prefill transmission was incomplete\n");
		return -1;
	}

	result->prefill_packets_sent = (uint32_t)sent;
	for (uint32_t index = 0; index < keys; index++) {
		uint32_t queue = prefill[index].predicted_queue;

		if (queue >= TG_MAX_RX_QUEUES) {
			fprintf(stderr, "Timing map prefill key has no predicted queue\n");
			return -1;
		}

		result->prefill_queue_packets[queue]++;
	}

	if (run->opts->timing.interval_ms)
		sleep_ms(run->opts->timing.interval_ms);

	return 0;
}

// Different-class trials rotate through the comparison queues
static const struct flow_tuple *trial_burst(const struct tg_options *opts,
		const struct timing_bursts *bursts, uint32_t candidate, int same_class,
		uint32_t *different_trials) {
	size_t offset = (size_t)candidate * bursts->tuples_per_trial;
	size_t queue;

	if (opts->timing.blind_candidates || same_class)
		return bursts->same_queue + offset;

	queue = (*different_trials)++ % bursts->other_queue_count;

	return bursts->other_queues + queue * tuples_per_queue(opts, bursts->tuples_per_trial) + offset;
}

// Blind candidates take their class from the RSS prediction, when one is available
static void describe_burst(const struct tg_options *opts, uint32_t probe_queue,
		const struct flow_tuple *burst, int same_class, struct timing_sample *sample) {
	sample->burst_queue = burst->predicted_queue;
	sample->candidate_saddr_be = burst->saddr_be;
	sample->candidate_sport_be = burst->sport_be;
	sample->candidate_dport_be = burst->dport_be;
	sample->same_queue = same_class;
	if (opts->timing.blind_candidates)
		sample->same_queue = probe_queue != TG_QUEUE_UNKNOWN &&
				burst->predicted_queue == probe_queue;
}

int net_run_timing_oracle(const struct tg_options *opts, const struct flow_tuple *probe,
		const struct timing_bursts *bursts, struct timing_result *result) {
	struct timing_run run = {
		.opts = opts,
		.probe_sock = -1,
		.sequence = 1,
		.burst_tuples = bursts->tuples_per_trial,
	};
	uint8_t *classes = NULL;
	uint32_t *order = NULL;
	uint32_t different_trials = 0;
	int return_value = -1;

	if (checked_packet_count(run.burst_tuples, opts->pkts_per_key, &run.burst_packets) != 0) {
		fprintf(stderr, "Timing burst packet count overflow\n");
		return -1;
	}

	initialize_timing_result(opts, probe, bursts, result);
	result->samples = calloc(result->trials, sizeof(*result->samples));
	classes = calloc(result->trials, sizeof(*classes));
	order = calloc(result->trials, sizeof(*order));
	if (!result->samples || !classes || !order) {
		perror("allocate timing samples");
		goto out;
	}

	if (build_trial_order(order, opts->timing.trials, opts->timing.passes,
				opts->timing.adjacent_passes, opts->timing.order_seed) != 0) {
		perror("allocate timing order");
		goto out;
	}

	if (!opts->timing.blind_candidates)
		randomized_classes(classes, result->trials, result->seed, opts->timing.paired_trials);

	run.probe_sock = open_probe_socket(opts, probe);
	if (run.probe_sock < 0)
		goto out;

	if (open_tx_context(opts, &run.tx) != 0)
		goto out;

	if (warm_up_timing_probe(&run, result->warmup_packets) != 0 ||
			prefill_limiter_map(&run, bursts->prefill, result) != 0)
		goto close_tx;

	for (uint32_t i = 0; i < result->trials; i++) {
		struct timing_sample *sample = &result->samples[i];
		uint32_t candidate = opts->timing.fresh_keys ? order[i] : 0;
		int same_class = !opts->timing.blind_candidates && classes[i];
		const struct flow_tuple *burst;

		burst = trial_burst(opts, bursts, candidate, same_class, &different_trials);
		sample->trial = i;
		sample->candidate_index = candidate;
		sample->pass = opts->timing.adjacent_passes ? i % opts->timing.passes :
													  i / opts->timing.trials;
		describe_burst(opts, result->probe_queue, burst, same_class, sample);

		if (measure_trial_baseline(&run, i, sample) != 0 ||
				run_loaded_trial(&run, burst, i, sample) != 0)
			goto close_tx;

		if (opts->timing.interval_ms)
			sleep_ms(opts->timing.interval_ms);
	}

	return_value = 0;

close_tx:
	close_tx_context(&run.tx);
out:
	if (run.probe_sock >= 0)
		close(run.probe_sock);

	free(classes);
	free(order);
	if (return_value != 0) {
		free(result->samples);
		result->samples = NULL;
	}

	return return_value;
}
