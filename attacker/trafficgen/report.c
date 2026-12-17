// SPDX-License-Identifier: GPL-2.0
#include <arpa/inet.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "cli_internal.h"
#include "json_writer.h"

static uint64_t elapsed_ns(uint64_t start_ns, uint64_t end_ns) {
	return end_ns >= start_ns ? end_ns - start_ns : 0;
}

static int write_attack_json(FILE *output, const struct tg_options *opts,
		const struct attack_result *result, const char *source) {
	struct json_writer json;
	uint64_t duration_ns;
	uint64_t eviction_window_ns;

	duration_ns = elapsed_ns(result->start_ns, result->retry_end_ns);
	eviction_window_ns = elapsed_ns(result->warmup_end_ns, result->retry_end_ns);

	json_init(&json, output);
	json_begin_object(&json, NULL);
	json_u64(&json, "schema_version", 2);
	json_u64(&json, "trial_id", opts->trial_id);
	json_string(&json, "target_source", source);
	json_string(&json, "chaff_profile", opts->chaff_profile);
	json_u64(&json, "chaff_seed", opts->flow_seed);
	json_bool(&json, "chaff_interleaved", opts->interleave);
	json_u64(&json, "packet_size", opts->packet_size);
	json_u64(&json, "target_queue", result->target_queue);
	json_u64(&json, "target_source_port", result->target_source_port);
	json_u64(&json, "cycles", result->cycles);
	json_u64(&json, "cycle_gap_ms", opts->cycle_gap_ms);
	json_u64(&json, "prefill_sources", opts->prefill_sources);
	json_u64(&json, "prefill_packets_per_source", opts->prefill_pkts);
	json_u64(&json, "prefill_intended", result->prefill_intended);
	json_u64(&json, "prefill_sent", result->prefill_sent);
	json_u64(&json, "warmup_intended", result->warmup_intended);
	json_u64(&json, "warmup_sent", result->warmup_sent);
	json_u64(&json, "chaff_intended", result->chaff_intended);
	json_u64(&json, "chaff_sent", result->chaff_sent);
	json_u64(&json, "during_intended", result->during_intended);
	json_u64(&json, "during_sent", result->during_sent);
	json_u64(&json, "retry_intended", result->retry_intended);
	json_u64(&json, "retry_sent", result->retry_sent);
	json_u64(&json, "start_ns", result->start_ns);
	json_u64(&json, "prefill_end_ns", result->prefill_end_ns);
	json_u64(&json, "warmup_end_ns", result->warmup_end_ns);
	json_u64(&json, "chaff_end_ns", result->chaff_end_ns);
	json_u64(&json, "retry_end_ns", result->retry_end_ns);
	json_u64(&json, "duration_ns", duration_ns);
	json_u64(&json, "eviction_window_ns", eviction_window_ns);
	json_u64(&json, "deadline_ns", result->deadline_ns);
	json_bool(&json, "within_deadline", result->within_deadline);
	json_end_object(&json);
	return json_finish(&json);
}

int write_attack_summary(const struct tg_options *opts, const struct attack_result *result) {
	const char *path = opts->summary_file;
	char source[INET_ADDRSTRLEN];
	FILE *output = stdout;

	inet_ntop(AF_INET, &opts->src_ip_be, source, sizeof(source));
	if (path) {
		output = fopen(path, "wx");
		if (!output) {
			perror("fopen attack summary");
			return -1;
		}
	}

	if (write_attack_json(output, opts, result, source) != 0) {
		perror("write attack summary");
		if (path)
			fclose(output);
		return -1;
	}

	if (path && fclose(output) != 0) {
		perror("fclose attack summary");
		return -1;
	}

	return 0;
}

static int write_workload_json(FILE *output, const struct tg_options *opts,
		const struct workload_result *result, const struct flow_tuple *tuples, size_t num_tuples) {
	struct json_writer json;

	json_init(&json, output);
	json_begin_object(&json, NULL);
	json_u64(&json, "schema_version", 1);
	json_string(&json, "kind", "workload");
	json_string(&json, "profile", opts->profile_name);
	json_u64(&json, "flows", num_tuples);
	json_u64(&json, "packets_per_flow", opts->pkts_per_key);
	json_bool(&json, "interleaved", opts->interleave);
	json_u64(&json, "flow_seed", opts->flow_seed);
	json_u64(&json, "rate_pps", opts->rate_pps);
	json_u64(&json, "intended", result->intended);
	json_u64(&json, "sent", result->sent);
	json_u64(&json, "start_ns", result->start_ns);
	json_u64(&json, "end_ns", result->end_ns);
	json_u64(&json, "duration_ns", elapsed_ns(result->start_ns, result->end_ns));
	json_begin_array(&json, "predicted_queues");
	for (size_t i = 0; i < num_tuples; i++)
		json_u64(&json, NULL, tuples[i].predicted_queue);
	json_end_array(&json);
	json_end_object(&json);
	return json_finish(&json);
}

int write_workload_summary(const struct tg_options *opts, const struct workload_result *result,
		const struct flow_tuple *tuples, size_t num_tuples) {
	FILE *output;

	if (!opts->summary_file)
		return 0;

	output = fopen(opts->summary_file, "wx");
	if (!output) {
		perror("fopen workload summary");
		return -1;
	}

	if (write_workload_json(output, opts, result, tuples, num_tuples) != 0) {
		perror("write workload summary");
		fclose(output);
		return -1;
	}

	if (fclose(output) != 0) {
		perror("fclose workload summary");
		return -1;
	}

	return 0;
}
