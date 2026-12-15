// SPDX-License-Identifier: GPL-2.0
#define _GNU_SOURCE
#include "json_writer.h"
#include "wan_burst_client.h"

#include <arpa/inet.h>
#include <inttypes.h>
#include <stdio.h>
#include <sys/utsname.h>

static const char *const kind_names[PROBE_KINDS] = { "waited", "baseline", "loaded" };

// Writes an empty CSV field when the value is not present
static void write_value(FILE *output, uint64_t value, int present) {
	if (present)
		fprintf(output, ",%" PRIu64, value);
	else
		fputs(",", output);
}

static void write_csv_header(FILE *output) {
	fputs("trial,start_offset_ns", output);
	for (int kind = 0; kind < PROBE_KINDS; kind++) {
		const char *name = kind_names[kind];

		fprintf(output, ",%s_sent_ns,%s_kernel_rx_ns,%s_user_rx_ns", name, name, name);
		fprintf(output, ",%s_server_rx_ns,%s_server_tx_ns", name, name);
	}
	fputs(",chaff_sent,chaff_first_sent_ns,chaff_last_sent_ns\n", output);
}

static void write_csv_row(FILE *output, uint32_t trial, const struct trial_record *record) {
	fprintf(output, "%" PRIu32 ",%" PRIu64, trial, record->start_offset_ns);
	for (int kind = 0; kind < PROBE_KINDS; kind++) {
		const struct probe_record *probe = &record->probes[kind];
		int received = probe->received;

		write_value(output, probe->sent_ns, probe->sent_ns != 0);
		write_value(output, probe->kernel_rx_ns, received && probe->kernel_rx_ns);
		write_value(output, probe->user_rx_ns, received);
		write_value(output, probe->server_rx_ns, received && probe->server_rx_ns);
		write_value(output, probe->server_tx_ns, received && probe->server_tx_ns);
	}

	fprintf(output, ",%" PRIu32, record->chaff_sent);
	write_value(output, record->chaff_first_sent_ns, record->chaff_sent != 0);
	write_value(output, record->chaff_last_sent_ns, record->chaff_sent != 0);
	fputc('\n', output);
}

// Writes one row per started trial. Missing times are left empty.
int write_csv(const struct client *client, const char *path) {
	FILE *output = fopen(path, "w");
	int failed;

	if (!output) {
		perror(path);
		return -1;
	}

	write_csv_header(output);
	for (uint32_t trial = 0; trial < client->started_trials; trial++)
		write_csv_row(output, trial, &client->trials[trial]);

	failed = ferror(output);
	if (fclose(output) != 0 || failed) {
		perror(path);
		return -1;
	}
	return 0;
}

static void write_client(struct json_writer *json, const struct client *client) {
	char address[INET_ADDRSTRLEN] = "";
	struct utsname system = { 0 };

	inet_ntop(AF_INET, &client->local.sin_addr, address, sizeof(address));
	uname(&system);

	json_begin_object(json, "client");
	json_string(json, "system", system.sysname);
	json_string(json, "release", system.release);
	json_string(json, "machine", system.machine);
	json_string(json, "timestamp_source", wan_timestamp_source());
	json_u64(json, "timestamp_resolution_ns", wan_timestamp_resolution_ns());
	json_string(json, "local_address", address);
	json_u64(json, "probe_port", ntohs(client->local.sin_port));
	json_end_object(json);
}

static void write_server(struct json_writer *json, const struct client *client) {
	char address[INET_ADDRSTRLEN] = "";

	inet_ntop(AF_INET, &client->server.sin_addr, address, sizeof(address));

	json_begin_object(json, "server");
	json_string(json, "address", address);
	json_u64(json, "echo_port", client->opts.echo_port);
	json_u64(json, "chaff_port", client->opts.chaff_port);
	json_end_object(json);
}

static void write_settings(struct json_writer *json, const struct client_options *opts) {
	json_begin_object(json, "settings");
	json_u64(json, "trials", opts->trials);
	json_u64(json, "duration_s", opts->duration_s);
	json_u64(json, "interval_us", opts->interval_us);
	json_u64(json, "chaff", opts->chaff);
	json_u64(json, "chaff_gap_ns", opts->chaff_gap_ns);
	json_u64(json, "loaded_after_chaff", opts->chaff / 2);
	json_bool(json, "waited_baseline", opts->waited_baseline);
	json_u64(json, "waited_timeout_ms", opts->waited_timeout_ms);
	json_u64(json, "payload_bytes", opts->payload_bytes);
	json_optional_string(json, "interface", opts->interface);
	json_end_object(json);
}

static void write_counts(struct json_writer *json, const struct client *client) {
	uint64_t sent[PROBE_KINDS] = { 0 };
	uint64_t received[PROBE_KINDS] = { 0 };
	uint64_t chaff_sent = 0;
	char key[32];

	for (uint32_t trial = 0; trial < client->started_trials; trial++) {
		const struct trial_record *record = &client->trials[trial];

		chaff_sent += record->chaff_sent;
		for (int kind = 0; kind < PROBE_KINDS; kind++) {
			sent[kind] += record->probes[kind].sent_ns != 0;
			received[kind] += record->probes[kind].received;
		}
	}

	json_begin_object(json, "counts");
	json_u64(json, "trials", client->started_trials);
	json_u64(json, "chaff_sent", chaff_sent);
	for (int kind = 0; kind < PROBE_KINDS; kind++) {
		snprintf(key, sizeof(key), "%s_sent", kind_names[kind]);
		json_u64(json, key, sent[kind]);
		snprintf(key, sizeof(key), "%s_received", kind_names[kind]);
		json_u64(json, key, received[kind]);
	}
	json_u64(json, "stray_replies", client->stray_replies);
	json_u64(json, "duplicate_replies", client->duplicate_replies);
	json_u64(json, "missing_kernel_timestamps", client->missing_timestamps);
	json_u64(json, "send_errors", client->send_errors);
	json_end_object(json);
}

int write_metadata(const struct client *client, const char *path, const char *status,
		uint64_t started_ns, uint64_t finished_ns) {
	struct json_writer json;
	FILE *output = fopen(path, "w");
	int result;

	if (!output) {
		perror(path);
		return -1;
	}

	json_init(&json, output);
	json_set_indent(&json, 2);
	json_begin_object(&json, NULL);
	json_u64(&json, "schema_version", 1);
	json_string(&json, "kind", "wan-burst-trace");
	json_string(&json, "label", client->opts.label);
	json_string(&json, "status", status);
	json_u64(&json, "run_id", client->run_id);
	json_u64(&json, "started_realtime_ns", started_ns);
	json_u64(&json, "finished_realtime_ns", finished_ns);
	write_client(&json, client);
	write_server(&json, client);
	write_settings(&json, &client->opts);
	write_counts(&json, client);
	json_end_object(&json);

	result = json_finish(&json);
	if (fclose(output) != 0)
		result = -1;
	if (result != 0)
		fprintf(stderr, "could not write %s\n", path);
	return result;
}
