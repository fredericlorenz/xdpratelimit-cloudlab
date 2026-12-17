// SPDX-License-Identifier: GPL-2.0
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cli_internal.h"

void print_tuple(uint32_t index, const struct flow_tuple *tuple) {
	char source[INET_ADDRSTRLEN];
	char destination[INET_ADDRSTRLEN];

	inet_ntop(AF_INET, &tuple->saddr_be, source, sizeof(source));
	inet_ntop(AF_INET, &tuple->daddr_be, destination, sizeof(destination));
	if (tuple->predicted_queue == TG_QUEUE_UNKNOWN) {
		printf("[%u] %s:%u -> %s:%u proto=%u predicted_queue=unknown\n", index, source,
				ntohs(tuple->sport_be), destination, ntohs(tuple->dport_be), tuple->proto);
	} else {
		printf("[%u] %s:%u -> %s:%u proto=%u predicted_queue=%u\n", index, source,
				ntohs(tuple->sport_be), destination, ntohs(tuple->dport_be), tuple->proto,
				tuple->predicted_queue);
	}
}

struct flow_tuple target_tuple(const struct tg_options *opts, const struct rss_config *rss) {
	struct flow_tuple target = {
		.saddr_be = opts->src_ip_be,
		.daddr_be = opts->dst_ip_be,
		.sport_be = htons(opts->base_sport),
		.dport_be = htons(opts->base_dport),
		.proto = (uint8_t)opts->proto,
		.predicted_queue = TG_QUEUE_UNKNOWN,
	};

	if (rss->loaded) {
		target.predicted_queue = rss_predict_queue(rss, target.saddr_be, target.daddr_be,
				target.sport_be, target.dport_be);
	}
	return target;
}

// Moves the target's source port up from --sport until RSS maps the target to the requested
// queue. The limiter keys on the source address, so the port only selects the queue.
static int steer_target(const struct tg_options *opts, const struct rss_config *rss,
		struct flow_tuple *target) {
	const uint32_t first = 1024;
	const uint32_t count = 65536 - first;
	uint32_t start = opts->base_sport >= first ? opts->base_sport - first : 0;

	for (uint32_t step = 0; step < count; step++) {
		uint16_t sport_be = htons((uint16_t)(first + (start + step) % count));
		uint32_t queue = rss_predict_queue(rss, target->saddr_be, target->daddr_be, sport_be,
				target->dport_be);

		if ((int)queue == opts->target_queue) {
			target->sport_be = sport_be;
			target->predicted_queue = queue;
			return 0;
		}
	}
	fprintf(stderr, "No target source port maps to queue %d\n", opts->target_queue);
	return -1;
}

// The protocol's minimum size is also its default, which keeps the original 16-byte payload.
static int resolve_packet_size(struct tg_options *opts) {
	uint32_t minimum;

	minimum = opts->proto == TG_PROTO_TCP ? TG_MIN_TCP_PACKET_LEN : TG_MIN_UDP_PACKET_LEN;
	if (opts->packet_size == 0)
		opts->packet_size = minimum;

	if (opts->packet_size < minimum) {
		fprintf(stderr, "Packet size must be at least %u bytes\n", minimum);
		return -1;
	}

	return 0;
}

int main(int argc, char **argv) {
	struct tg_options opts = {
		.profile_name = "probe",
		.src_ip_be = 0,
		.dst_ip_be = 0,
		.base_sport = 50000,
		.base_dport = 1234,
		.key_mode = TG_KEY_SOURCE,
		.proto = TG_PROTO_UDP,
		.target_queue = -1,
		.num_keys = 256,
		.pkts_per_key = 1,
		.rate_pps = 0,
		.warmup_pkts = 11,
		.retry_pkts = 1,
		.deadline_ms = 900,
		.prefill_pkts = 1,
		.cycles = 1,
		.timing = {
			.trials = 200,
			.timeout_ms = 250,
			.anchor_timeout_ms = 250,
			.interval_ms = 5,
			.burst_dport = 1235,
			.seed = 1,
			.loaded_probes = 1,
			.passes = 1,
		},
		.chaff_profile = "steered",
	};
	const struct traffic_profile *profile;
	const struct traffic_profile *chaff_profile;
	struct rss_config rss = {};
	struct flow_tuple *tuples = NULL;
	struct flow_tuple *prefill = NULL;
	struct flow_tuple target;
	struct tg_options chaff_opts;
	int is_attack = 0;
	int result;

	parse_ipv4("10.77.0.2", &opts.src_ip_be);
	parse_ipv4("10.77.0.1", &opts.dst_ip_be);

	if (parse_options(argc, argv, &opts) != 0) {
		usage(argv[0]);
		return EXIT_FAILURE;
	}
	if (resolve_packet_size(&opts) != 0)
		return EXIT_FAILURE;

	profile = find_profile(opts.profile_name);
	if (!profile) {
		fprintf(stderr, "Unknown profile: %s\n", opts.profile_name);
		list_profiles();
		return EXIT_FAILURE;
	}

	is_attack = strcmp(opts.profile_name, "attack") == 0;
	chaff_profile = profile;
	if (is_attack) {
		chaff_profile = find_profile(opts.chaff_profile);
		if (!chaff_profile) {
			fprintf(stderr, "Unknown attack chaff profile: %s\n", opts.chaff_profile);
			return EXIT_FAILURE;
		}
	}

	if (opts.rss_file && rss_load_file(opts.rss_file, &rss) < 0)
		return EXIT_FAILURE;
	if (strcmp(opts.profile_name, "timing") == 0)
		return run_timing_profile(&opts, &rss) == 0 ? EXIT_SUCCESS : EXIT_FAILURE;

	target = target_tuple(&opts, &rss);
	if (is_attack) {
		if (!opts.trial_id) {
			fprintf(stderr, "Attack profile requires --trial-id from the victim attachment\n");
			return EXIT_FAILURE;
		}
		if (opts.key_mode != TG_KEY_SOURCE) {
			fprintf(stderr, "Attack profile currently requires --key source for target auditing\n");
			return EXIT_FAILURE;
		}
		if (!rss.loaded || target.predicted_queue == TG_QUEUE_UNKNOWN) {
			fprintf(stderr, "Attack profile requires a valid --rss-file\n");
			return EXIT_FAILURE;
		}
		if (opts.target_queue >= 0 && (uint32_t)opts.target_queue != target.predicted_queue &&
				steer_target(&opts, &rss, &target) != 0)
			return EXIT_FAILURE;
		opts.target_queue = (int)target.predicted_queue;
		if (opts.during_pkts > opts.num_keys) {
			fprintf(stderr, "--during-pkts must not exceed --keys\n");
			return EXIT_FAILURE;
		}
		if ((uint64_t)opts.num_keys * opts.cycles > MAX_SOURCE_KEYS) {
			fprintf(stderr, "--keys times --cycles exhausts the chaff source range\n");
			return EXIT_FAILURE;
		}
	}

	// Every attack cycle has its own block of chaff keys
	chaff_opts = opts;
	if (is_attack)
		chaff_opts.num_keys = opts.num_keys * opts.cycles;
	tuples = calloc(chaff_opts.num_keys, sizeof(*tuples));
	if (is_attack && opts.prefill_sources)
		prefill = calloc(opts.prefill_sources, sizeof(*prefill));
	if (!tuples || (is_attack && opts.prefill_sources && !prefill)) {
		perror("calloc tuples");
		result = -1;
		goto out;
	}
	result = (is_attack ? chaff_profile : profile)->generate_tuples(&chaff_opts, &rss, tuples);
	if (result == 0 && prefill)
		result = generate_prefill_tuples(&opts, &rss, prefill);
	if (result != 0)
		goto out;

	if (opts.dry_run) {
		if (is_attack) {
			printf("target:\n");
			print_tuple(0, &target);
			if (prefill)
				printf("prefill:\n");
			for (uint32_t i = 0; prefill && i < opts.prefill_sources; i++)
				print_tuple(i, &prefill[i]);
			printf("chaff:\n");
		}
		for (uint32_t i = 0; i < chaff_opts.num_keys; i++)
			print_tuple(i, &tuples[i]);
		goto out;
	}

	if (is_attack) {
		struct attack_result attack_result;

		result = net_transmit_attack(&opts, &target, prefill, opts.prefill_sources, tuples,
				opts.num_keys, &attack_result);
		if (write_attack_summary(&opts, &attack_result) != 0)
			result = -1;
	} else {
		struct workload_result workload_result;

		result = net_transmit_workload(&opts, tuples, opts.num_keys, &workload_result);
		if (result == 0 && write_workload_summary(&opts, &workload_result, tuples, opts.num_keys))
			result = -1;
	}
out:
	free(prefill);
	free(tuples);
	return result == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
