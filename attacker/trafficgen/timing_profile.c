// SPDX-License-Identifier: GPL-2.0
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>

#include "cli_internal.h"
#include "timing_internal.h"

#define TIMING_MAX_TRIAL_POSITIONS 1000000U

// Burst tuples of one timing run
struct timing_tuples {
	struct flow_tuple *same_queue; // Same-queue bursts or blind candidates, then prefill keys
	struct flow_tuple *other_queues; // One block of keys per comparison queue
	uint32_t comparison_queues[TG_MAX_RX_QUEUES];
	uint32_t comparison_queue_count;
	uint64_t keys; // Keys in one block or blind candidates without prefill keys
};

// Moves the probe source port until the probe tuple hashes to the requested queue
static int select_target_port(struct tg_options *opts, const struct rss_config *rss) {
	uint32_t requested_queue = (uint32_t)opts->target_queue;

	if (!rss->loaded || !rss_has_queue(rss, requested_queue)) {
		fprintf(stderr, "Requested timing target queue is absent from RSS table\n");
		return -1;
	}

	for (uint32_t offset = 0; offset < UINT16_MAX; offset++) {
		uint32_t port = ((uint32_t)opts->base_sport - 1 + offset) % UINT16_MAX + 1;
		uint32_t queue = rss_predict_queue(rss, opts->src_ip_be, opts->dst_ip_be,
				htons((uint16_t)port), htons(opts->base_dport));

		if (queue == requested_queue) {
			opts->base_sport = (uint16_t)port;
			return 0;
		}
	}

	fprintf(stderr, "Could not find a target source port for queue %u\n", requested_queue);
	return -1;
}

// A failed condition rejects the options with its message
struct timing_check {
	int failed;
	const char *message;
};

static int validate_timing_options(const struct tg_options *opts, const struct rss_config *rss,
		const struct flow_tuple *target, uint64_t *keys) {
	const struct timing_options *timing = &opts->timing;
	int blind = timing->blind_candidates;
	int several_probes = timing->loaded_probes > 1;
	uint64_t burst_packets = (uint64_t)opts->num_keys * opts->pkts_per_key;
	uint64_t positions = (uint64_t)timing->trials * timing->passes;
	
	const struct timing_check checks[] = {
		{ opts->proto != TG_PROTO_UDP, "Timing profile requires UDP probes" },
		{ !blind && target->predicted_queue == TG_QUEUE_UNKNOWN,
				"Timing profile requires a valid --rss-file" },
		{ timing->burst_dport == opts->base_dport,
				"Timing burst port must differ from the echo port" },
		{ burst_packets < 2, "Timing profile requires at least two burst packets" },
		{ timing->paired_trials && timing->trials % 2 != 0,
				"Paired timing mode requires an even trial count" },
		{ blind && !timing->fresh_keys, "Blind candidates require fresh timing keys" },
		{ blind && opts->num_keys != 1, "Blind candidates require exactly one key per trial" },
		{ blind && timing->paired_trials, "Blind candidates cannot use paired class trials" },
		{ several_probes && timing->probe_at_end,
				"Several loaded probes require middle placement" },
		{ several_probes && opts->num_keys != 1,
				"Several loaded probes require exactly one key per trial" },
		{ several_probes && opts->pkts_per_key <= timing->loaded_probes,
				"Several loaded probes require more packets per key than probes" },
		{ timing->passes > 1 && !blind, "Repeated passes require blind candidates" },
		{ timing->adjacent_passes && timing->passes < 2,
				"Adjacent passes require --passes of at least 2" },
		{ positions > TIMING_MAX_TRIAL_POSITIONS, "Timing trials times passes exceeds 1000000" },
		{ timing->order_seed && !timing->fresh_keys,
				"Candidate order seeds require fresh timing keys" },
		{ timing->prefill_keys && !blind, "Timing map prefill requires blind candidates" },
		// The victim audit needs the queue of every prefill packet
		{ timing->prefill_keys && !rss->loaded, "Timing map prefill requires a valid --rss-file" },
	};

	for (size_t i = 0; i < sizeof(checks) / sizeof(checks[0]); i++) {
		if (checks[i].failed) {
			fprintf(stderr, "%s\n", checks[i].message);
			return -1;
		}
	}

	*keys = opts->num_keys;
	if (timing->fresh_keys)
		*keys *= timing->trials;
	if (*keys > MAX_SOURCE_KEYS) {
		fprintf(stderr, "Timing trial requires too many generated source keys\n");
		return -1;
	}
	if (blind && *keys + timing->prefill_keys >= UINT16_MAX) {
		fprintf(stderr, "Blind candidate pool exceeds its seeded source network\n");
		return -1;
	}
	return 0;
}

// Unsteered candidates in 10.(100 + seed % 4).0.0/16 with seeded random source ports. The RSS
// prediction only labels them for the evaluation. Prefill keys continue the same sequence, so
// adding them leaves every candidate unchanged.
static void generate_blind_candidates(const struct tg_options *opts, const struct rss_config *rss,
		uint64_t count, struct flow_tuple *candidates) {
	uint64_t state = opts->timing.seed;
	uint32_t network = 100U + (uint32_t)(opts->timing.seed % 4);
	uint32_t source_base = (10U << 24) | (network << 16);

	for (uint64_t index = 0; index < count; index++) {
		struct flow_tuple *candidate = &candidates[index];
		uint64_t value = xorshift64_next(&state);

		candidate->saddr_be = htonl(source_base + (uint32_t)index + 1);
		candidate->daddr_be = opts->dst_ip_be;
		candidate->sport_be = htons((uint16_t)(1024 + value % (UINT16_MAX - 1024 + 1)));
		candidate->dport_be = htons(opts->timing.burst_dport);
		candidate->proto = (uint8_t)opts->proto;
		candidate->predicted_queue = TG_QUEUE_UNKNOWN;
		if (rss->loaded) {
			candidate->predicted_queue = rss_predict_queue(rss, candidate->saddr_be,
					candidate->daddr_be, candidate->sport_be, candidate->dport_be);
		}
	}
}

// Collects every RSS queue other than the probe queue
static int find_comparison_queues(const struct rss_config *rss, uint32_t probe_queue,
		struct timing_tuples *tuples) {
	tuples->comparison_queue_count = 0;
	for (size_t i = 0; i < rss->indir_len; i++) {
		uint32_t queue = rss->indir[i];
		int seen = queue == probe_queue;

		for (uint32_t existing = 0; existing < tuples->comparison_queue_count && !seen; existing++)
			seen = tuples->comparison_queues[existing] == queue;
		if (seen)
			continue;
		if (tuples->comparison_queue_count == TG_MAX_RX_QUEUES) {
			fprintf(stderr, "Timing profile supports at most %u comparison queues\n",
					TG_MAX_RX_QUEUES);
			return -1;
		}
		tuples->comparison_queues[tuples->comparison_queue_count++] = queue;
	}

	if (tuples->comparison_queue_count == 0) {
		fprintf(stderr, "Timing profile requires at least two RSS queues\n");
		return -1;
	}
	return 0;
}

static int generate_steered_bursts(const struct tg_options *opts, const struct rss_config *rss,
		uint32_t probe_queue, struct timing_tuples *tuples) {
	const struct traffic_profile *steered = find_profile("steered");
	struct tg_options burst_opts = *opts;
	size_t block = (size_t)tuples->keys;

	if (find_comparison_queues(rss, probe_queue, tuples) != 0)
		return -1;

	tuples->other_queues = calloc(block * tuples->comparison_queue_count,
			sizeof(*tuples->other_queues));
	if (!tuples->other_queues) {
		perror("calloc other timing tuples");
		return -1;
	}

	burst_opts.num_keys = (uint32_t)block;
	burst_opts.base_dport = opts->timing.burst_dport;
	burst_opts.target_queue = (int)probe_queue;
	if (steered->generate_tuples(&burst_opts, rss, tuples->same_queue) < 0)
		return -1;

	for (uint32_t queue = 0; queue < tuples->comparison_queue_count; queue++) {
		burst_opts.target_queue = (int)tuples->comparison_queues[queue];
		if (steered->generate_tuples(&burst_opts, rss, tuples->other_queues + queue * block) < 0)
			return -1;
	}
	return 0;
}

// Prints the first trial's bursts or every blind candidate
static void print_timing_dry_run(const struct tg_options *opts, const struct flow_tuple *target,
		const struct timing_tuples *tuples) {
	uint64_t shown = opts->timing.blind_candidates ? tuples->keys : opts->num_keys;

	if (opts->timing.prefill_keys) {
		printf("map prefill keys: %u (pool indexes %llu-%llu)\n", opts->timing.prefill_keys,
				(unsigned long long)tuples->keys,
				(unsigned long long)tuples->keys + opts->timing.prefill_keys - 1);
	}
	printf("target:\n");
	print_tuple(0, target);
	puts(opts->timing.blind_candidates ? "blind candidate bursts:" : "same-queue burst:");
	for (uint64_t i = 0; i < shown; i++)
		print_tuple((uint32_t)i, &tuples->same_queue[i]);

	for (uint32_t queue = 0; queue < tuples->comparison_queue_count; queue++) {
		const struct flow_tuple *block = tuples->other_queues + queue * (size_t)tuples->keys;

		printf("different-queue burst (queue %u):\n", tuples->comparison_queues[queue]);
		for (uint32_t i = 0; i < opts->num_keys; i++)
			print_tuple(i, &block[i]);
	}
}

static int run_timing_oracle(const struct tg_options *opts, const struct flow_tuple *target,
		const struct timing_tuples *tuples) {
	struct timing_bursts bursts = {
		.same_queue = tuples->same_queue,
		.other_queues = tuples->other_queues,
		.other_queue_count = tuples->comparison_queue_count,
		.tuples_per_trial = opts->num_keys,
		.prefill = opts->timing.prefill_keys ? tuples->same_queue + tuples->keys : NULL,
	};
	struct timing_result result = { 0 };
	int status;

	status = net_run_timing_oracle(opts, target, &bursts, &result);
	if (status == 0 && write_timing_summary(opts, &result) != 0)
		status = -1;
	free(result.samples);
	return status;
}

int run_timing_profile(struct tg_options *opts, const struct rss_config *rss) {
	struct timing_tuples tuples = { 0 };
	struct flow_tuple target;
	uint64_t pool;
	int status = -1;

	if (opts->target_queue >= 0 && select_target_port(opts, rss) != 0)
		return -1;
	target = target_tuple(opts, rss);
	if (validate_timing_options(opts, rss, &target, &tuples.keys) != 0)
		return -1;

	pool = tuples.keys + opts->timing.prefill_keys;
	tuples.same_queue = calloc((size_t)pool, sizeof(*tuples.same_queue));
	if (!tuples.same_queue) {
		perror("calloc timing tuples");
		return -1;
	}

	if (opts->timing.blind_candidates)
		generate_blind_candidates(opts, rss, pool, tuples.same_queue);
	else if (generate_steered_bursts(opts, rss, target.predicted_queue, &tuples) != 0)
		goto out;

	if (opts->dry_run) {
		print_timing_dry_run(opts, &target, &tuples);
		status = 0;
	} else {
		status = run_timing_oracle(opts, &target, &tuples);
	}

out:
	free(tuples.other_queues);
	free(tuples.same_queue);
	return status;
}
