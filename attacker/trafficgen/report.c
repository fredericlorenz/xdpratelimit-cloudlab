// SPDX-License-Identifier: GPL-2.0
#include <arpa/inet.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "cli_internal.h"
#include "json_writer.h"

static int write_attack_json(FILE *output, const struct tg_options *opts,
			     const struct attack_result *result, const char *source) {
	struct json_writer json;
	uint64_t duration_ns;
	uint64_t eviction_window_ns;

	duration_ns = result->retry_end_ns >= result->start_ns ?
		result->retry_end_ns - result->start_ns : 0;
	eviction_window_ns = result->retry_end_ns >= result->warmup_end_ns ?
		result->retry_end_ns - result->warmup_end_ns : 0;

	json_init(&json, output);
	json_begin_object(&json, NULL);
	json_u64(&json, "schema_version", 2);
	json_u64(&json, "trial_id", opts->trial_id);
	json_string(&json, "target_source", source);
	json_string(&json, "chaff_profile", opts->chaff_profile);
	json_u64(&json, "packet_size", opts->packet_size);
	json_u64(&json, "target_queue", result->target_queue);
	json_u64(&json, "warmup_intended", result->warmup_intended);
	json_u64(&json, "warmup_sent", result->warmup_sent);
	json_u64(&json, "chaff_intended", result->chaff_intended);
	json_u64(&json, "chaff_sent", result->chaff_sent);
	json_u64(&json, "retry_intended", result->retry_intended);
	json_u64(&json, "retry_sent", result->retry_sent);
	json_u64(&json, "start_ns", result->start_ns);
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

int write_workload_summary(const struct tg_options *opts,
			   const struct workload_result *result,
			   const struct flow_tuple *tuples,
			   size_t num_tuples) {
	FILE *output;
	uint64_t duration_ns;

	if (!opts->summary_file)
		return 0;
	output = fopen(opts->summary_file, "wx");
	if (!output) {
		perror("fopen workload summary");
		return -1;
	}
	duration_ns = result->end_ns - result->start_ns;
	if (fprintf(output,
		    "{\"schema_version\":1,\"kind\":\"workload\","
		    "\"profile\":\"%s\",\"flows\":%zu,\"packets_per_flow\":%u,"
		    "\"interleaved\":%s,\"flow_seed\":%u,\"rate_pps\":%u,"
		    "\"intended\":%zu,"
		    "\"sent\":%zu,\"start_ns\":%llu,\"end_ns\":%llu,"
		    "\"duration_ns\":%llu,\"predicted_queues\":[",
		    opts->profile_name, num_tuples, opts->pkts_per_key,
		    opts->interleave ? "true" : "false", opts->flow_seed, opts->rate_pps,
		    result->intended, result->sent,
		    (unsigned long long)result->start_ns,
		    (unsigned long long)result->end_ns,
		    (unsigned long long)duration_ns) < 0)
		goto fail;
	for (size_t i = 0; i < num_tuples; i++) {
		if (fprintf(output, "%s%u", i ? "," : "", tuples[i].predicted_queue) < 0)
			goto fail;
	}
	if (fprintf(output, "]}\n") < 0 || fclose(output) != 0)
		return -1;
	return 0;

fail:
	perror("write workload summary");
	fclose(output);
	return -1;
}
