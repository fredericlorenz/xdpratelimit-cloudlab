// SPDX-License-Identifier: GPL-2.0
#include <arpa/inet.h>
#include <stdint.h>
#include <stdio.h>

#include "cli_internal.h"
#include "json_writer.h"

static const char *sample_class(const struct timing_sample *sample) {
	if (sample->burst_queue == TG_QUEUE_UNKNOWN)
		return "unknown";
	return sample->same_queue ? "same" : "different";
}

static void write_comparison_queues(struct json_writer *json, const struct timing_result *result) {
	json_begin_array(json, "comparison_queues");
	for (uint32_t index = 0; index < result->comparison_queue_count; index++)
		json_u64(json, NULL, result->comparison_queues[index]);
	json_end_array(json);
}

static void write_prefill_queues(struct json_writer *json, const struct timing_result *result) {
	char queue_key[16];

	json_begin_object(json, "prefill_queue_packets");
	for (uint32_t queue = 0; queue < TG_MAX_RX_QUEUES; queue++) {
		uint32_t packets = result->prefill_queue_packets[queue];

		if (!packets)
			continue;
		snprintf(queue_key, sizeof(queue_key), "%u", queue);
		json_u64(json, queue_key, packets);
	}
	json_end_object(json);
}

static void write_timing_settings(struct json_writer *json, const struct tg_options *opts,
		const struct timing_result *result) {
	uint64_t burst_packets = (uint64_t)result->burst_keys * result->packets_per_key;

	json_u64(json, "schema_version", 4);
	json_string(json, "mode", "rtt");
	json_bool(json, "fresh_keys", result->fresh_keys);
	json_bool(json, "paired_trials", result->paired_trials);
	json_bool(json, "blind_candidates", result->blind_candidates);
	json_u64(json, "probe_queue", result->probe_queue);
	json_u64(json, "comparison_queue", result->comparison_queue);
	write_comparison_queues(json, result);
	json_u64(json, "trials", result->trials);
	json_u64(json, "burst_keys", result->burst_keys);
	json_u64(json, "packets_per_key", result->packets_per_key);
	json_u64(json, "packet_size", opts->packet_size);
	json_u64(json, "burst_packets", burst_packets);
	json_u64(json, "seed", result->seed);
	json_u64(json, "timeout_ms", opts->timing.timeout_ms);
	json_u64(json, "interval_ms", opts->timing.interval_ms);
	json_u64(json, "warmup_packets", result->warmup_packets);
	json_u64(json, "probe_packets_per_trial", result->probe_packets_per_trial);
	json_u64(json, "anchor_timeout_ms", opts->timing.anchor_timeout_ms);
	json_u64(json, "order_seed", result->order_seed);
	json_bool(json, "kernel_rx_timestamps", 1);
	json_string(json, "probe_placement", result->probe_at_end ? "end" : "middle");
	json_u64(json, "loaded_probes_per_trial", result->loaded_probes);
	json_u64(json, "passes", result->passes);
	json_bool(json, "adjacent_passes", result->adjacent_passes);
	json_u64(json, "prefill_keys", result->prefill_keys);
	json_u64(json, "prefill_packets_sent", result->prefill_packets_sent);
	json_u64(json, "prefill_started_ns", result->prefill_started_ns);
	json_u64(json, "prefill_finished_ns", result->prefill_finished_ns);
	write_prefill_queues(json, result);
}

// A received probe can still lack a kernel timestamp, which is stored as zero
static void write_kernel_rtt(struct json_writer *json, const char *key, int received,
		uint64_t rtt_ns) {
	json_optional_u64(json, key, received && rtt_ns, rtt_ns);
}

static void write_loaded_probes(struct json_writer *json, const struct timing_sample *sample) {
	json_begin_array(json, "loaded_probes");
	for (uint32_t index = 0; index < sample->loaded_probes_sent; index++) {
		int received = sample->loaded_probe_received[index];

		json_begin_object(json, NULL);
		json_u64(json, "sequence", sample->loaded_sequences[index]);
		json_bool(json, "received", received);
		json_optional_u64(json, "rtt_ns", received, sample->loaded_rtts_ns[index]);
		write_kernel_rtt(json, "kernel_rtt_ns", received, sample->loaded_kernel_rtts_ns[index]);
		json_end_object(json);
	}
	json_end_array(json);
}

static int write_timing_sample(struct json_writer *json, const struct timing_sample *sample) {
	char candidate_source[INET_ADDRSTRLEN];

	if (!inet_ntop(AF_INET, &sample->candidate_saddr_be, candidate_source,
				sizeof(candidate_source)))
		return -1;

	json_newline(json);
	json_begin_object(json, NULL);
	json_u64(json, "trial", sample->trial);
	json_u64(json, "candidate_index", sample->candidate_index);
	json_u64(json, "pass", sample->pass);
	json_string(json, "class", sample_class(sample));
	json_u64(json, "burst_queue", sample->burst_queue);
	json_string(json, "candidate_source", candidate_source);
	json_u64(json, "candidate_source_port", ntohs(sample->candidate_sport_be));
	json_u64(json, "candidate_destination_port", ntohs(sample->candidate_dport_be));
	json_bool(json, "baseline_received", sample->baseline_received);
	json_bool(json, "loaded_received", sample->loaded_received);
	json_optional_u64(json, "baseline_rtt_ns", sample->baseline_received, sample->baseline_rtt_ns);
	json_optional_u64(json, "loaded_rtt_ns", sample->loaded_received, sample->loaded_rtt_ns);
	write_kernel_rtt(json, "baseline_kernel_rtt_ns", sample->baseline_received,
			sample->baseline_kernel_rtt_ns);
	write_kernel_rtt(json, "loaded_kernel_rtt_ns", sample->loaded_received,
			sample->loaded_kernel_rtt_ns);
	write_loaded_probes(json, sample);
	json_u64(json, "loaded_probes_sent", sample->loaded_probes_sent);
	json_u64(json, "loaded_probes_received", sample->loaded_probes_received);
	json_u64(json, "retry_started_ns", sample->retry_started_ns);
	json_u64(json, "burst_started_ns", sample->burst_started_ns);
	json_u64(json, "burst_finished_ns", sample->burst_finished_ns);
	json_end_object(json);
	return 0;
}

static int write_timing_json(FILE *output, const struct tg_options *opts,
		const struct timing_result *result) {
	struct json_writer json;

	json_init(&json, output);
	json_begin_object(&json, NULL);
	write_timing_settings(&json, opts, result);
	json_begin_array(&json, "samples");
	for (uint32_t index = 0; index < result->trials; index++) {
		if (write_timing_sample(&json, &result->samples[index]) != 0)
			return -1;
	}
	json_end_array(&json);
	json_end_object(&json);
	return json_finish(&json);
}

int write_timing_summary(const struct tg_options *opts, const struct timing_result *result) {
	FILE *output = stdout;

	if (opts->summary_file) {
		output = fopen(opts->summary_file, "wx");
		if (!output) {
			perror("fopen timing summary");
			return -1;
		}
	}

	if (write_timing_json(output, opts, result) != 0) {
		perror("write timing summary");
		if (opts->summary_file)
			fclose(output);
		return -1;
	}

	if (opts->summary_file && fclose(output) != 0) {
		perror("fclose timing summary");
		return -1;
	}
	return 0;
}
