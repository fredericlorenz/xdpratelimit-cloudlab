// SPDX-License-Identifier: GPL-2.0
#include <arpa/inet.h>
#include <stdint.h>
#include <stdio.h>

#include "cli_internal.h"

static int write_attack_json(FILE *output, const struct tg_options *opts,
			     const struct attack_result *result, const char *source) {
	uint64_t duration_ns;
	uint64_t eviction_window_ns;

	duration_ns = result->retry_end_ns >= result->start_ns ?
		result->retry_end_ns - result->start_ns : 0;
	eviction_window_ns = result->retry_end_ns >= result->warmup_end_ns ?
		result->retry_end_ns - result->warmup_end_ns : 0;

	if (fprintf(output,
		    "{"
		    "\"schema_version\":2,"
		    "\"trial_id\":%llu,"
		    "\"target_source\":\"%s\","
		    "\"chaff_profile\":\"%s\","
		    "\"packet_size\":%u,"
		    "\"target_queue\":%u,",
		    (unsigned long long)opts->trial_id,
		    source,
		    opts->chaff_profile,
		    opts->packet_size,
		    result->target_queue) < 0)
		return -1;

	if (fprintf(output,
		    "\"warmup_intended\":%zu,"
		    "\"warmup_sent\":%zu,"
		    "\"chaff_intended\":%zu,"
		    "\"chaff_sent\":%zu,"
		    "\"retry_intended\":%zu,"
		    "\"retry_sent\":%zu,",
		    result->warmup_intended,
		    result->warmup_sent,
		    result->chaff_intended,
		    result->chaff_sent,
		    result->retry_intended,
		    result->retry_sent) < 0)
		return -1;

	if (fprintf(output,
		    "\"start_ns\":%llu,"
		    "\"warmup_end_ns\":%llu,"
		    "\"chaff_end_ns\":%llu,"
		    "\"retry_end_ns\":%llu,"
		    "\"duration_ns\":%llu,"
		    "\"eviction_window_ns\":%llu,",
		    (unsigned long long)result->start_ns,
		    (unsigned long long)result->warmup_end_ns,
		    (unsigned long long)result->chaff_end_ns,
		    (unsigned long long)result->retry_end_ns,
		    (unsigned long long)duration_ns,
		    (unsigned long long)eviction_window_ns) < 0)
		return -1;

	if (fprintf(output,
		    "\"deadline_ns\":%llu,"
		    "\"within_deadline\":%s"
		    "}\n",
		    (unsigned long long)result->deadline_ns,
		    result->within_deadline ? "true" : "false") < 0)
		return -1;

	return 0;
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
