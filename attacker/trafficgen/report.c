// SPDX-License-Identifier: GPL-2.0
#include <arpa/inet.h>
#include <stdint.h>
#include <stdio.h>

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
