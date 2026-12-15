// SPDX-License-Identifier: GPL-2.0
#define _GNU_SOURCE
#include "wan_burst_client.h"

#include <errno.h>
#include <stdio.h>
#include <sys/socket.h>

// Matches every queued reply to the probe it answers
static void drain_replies(struct client *client) {
	int sock = client->probe_sock;
	unsigned char buffer[2048];

	for (;;) {
		struct wan_fields fields;
		struct probe_record *probe;
		uint64_t kernel_rx_ns;
		uint64_t user_rx_ns;
		ssize_t length;

		length = wan_receive(sock, buffer, sizeof(buffer), MSG_DONTWAIT, NULL, &kernel_rx_ns);
		user_rx_ns = wan_realtime_ns();
		if (length < 0) {
			if (errno == EINTR)
				continue;
			if (errno != EAGAIN && errno != EWOULDBLOCK)
				perror("recvmsg");
			return;
		}

		if (wan_decode(buffer, (size_t)length, &fields) != 0 || fields.run_id != client->run_id ||
				fields.kind >= PROBE_KINDS || fields.trial >= client->started_trials) {
			client->stray_replies++;
			continue;
		}

		probe = &client->trials[fields.trial].probes[fields.kind];
		if (!probe->sent_ns) {
			client->stray_replies++;
			continue;
		}
		if (probe->received) {
			client->duplicate_replies++;
			continue;
		}

		if (!kernel_rx_ns)
			client->missing_timestamps++;
		probe->received = 1;
		probe->kernel_rx_ns = kernel_rx_ns;
		probe->user_rx_ns = user_rx_ns;
		probe->server_rx_ns = fields.server_rx_ns;
		probe->server_tx_ns = fields.server_tx_ns;
	}
}

// Busy-waits so that macOS timer coalescing and sleep granularity cannot shift the schedule.
// Replies are drained while waiting.
static void wait_until(struct client *client, uint64_t deadline_ns) {
	while (!stop_requested && wan_monotonic_ns() < deadline_ns)
		drain_replies(client);
}

static void spin_until(uint64_t deadline_ns) {
	while (wan_monotonic_ns() < deadline_ns) {
		// Busy-wait for sub-microsecond chaff spacing
	}
}

static int send_packet(struct client *client, int sock, uint32_t trial, uint16_t kind,
		uint16_t index, uint64_t *sent_ns) {
	struct wan_fields fields = {
		.magic = WAN_MAGIC,
		.run_id = client->run_id,
		.trial = trial,
		.kind = kind,
		.index = index,
	};
	uint64_t now;

	wan_encode(client->packet, &fields);
	now = wan_realtime_ns();
	if (send(sock, client->packet, client->opts.payload_bytes, 0) !=
			(ssize_t)client->opts.payload_bytes) {
		client->send_errors++;
		return -1;
	}

	*sent_ns = now;
	return 0;
}

static void send_probe(struct client *client, uint32_t trial, uint16_t kind) {
	struct probe_record *probe = &client->trials[trial].probes[kind];

	send_packet(client, client->probe_sock, trial, kind, 0, &probe->sent_ns);
}

static void send_chaff(struct client *client, uint32_t trial, uint16_t index) {
	struct trial_record *record = &client->trials[trial];
	uint64_t sent_ns;

	if (send_packet(client, client->chaff_sock, trial, WAN_KIND_CHAFF, index, &sent_ns) != 0)
		return;

	if (!record->chaff_sent)
		record->chaff_first_sent_ns = sent_ns;
	record->chaff_last_sent_ns = sent_ns;
	record->chaff_sent++;
}

// Sends the waited baseline and waits for its reply or the timeout
static void send_waited_baseline(struct client *client, uint32_t trial) {
	const struct probe_record *waited = &client->trials[trial].probes[WAN_KIND_WAITED];
	uint64_t timeout_ns = (uint64_t)client->opts.waited_timeout_ms * 1000000ULL;
	uint64_t deadline;

	send_probe(client, trial, WAN_KIND_WAITED);
	deadline = wan_monotonic_ns() + timeout_ns;
	while (waited->sent_ns && !waited->received && !stop_requested && wan_monotonic_ns() < deadline)
		drain_replies(client);
}

// Sends the pipelined baseline and the burst with the loaded probe after its first half
static void send_burst(struct client *client, uint32_t trial) {
	const struct client_options *opts = &client->opts;
	uint64_t burst_start;

	send_probe(client, trial, WAN_KIND_BASELINE);
	burst_start = wan_monotonic_ns();
	for (uint32_t index = 0; index < opts->chaff; index++) {
		if (index == opts->chaff / 2)
			send_probe(client, trial, WAN_KIND_LOADED);
		if (opts->chaff_gap_ns)
			spin_until(burst_start + (uint64_t)index * opts->chaff_gap_ns);
		send_chaff(client, trial, (uint16_t)index);
	}

	if (!opts->chaff)
		send_probe(client, trial, WAN_KIND_LOADED);
}

void run_trials(struct client *client) {
	const struct client_options *opts = &client->opts;
	uint64_t run_start = wan_monotonic_ns();
	uint64_t interval_ns = (uint64_t)opts->interval_us * 1000ULL;
	uint64_t duration_ns = (uint64_t)opts->duration_s * 1000000000ULL;
	uint64_t next_start = run_start;

	for (uint32_t trial = 0; trial < opts->trials && !stop_requested; trial++) {
		uint64_t now;

		wait_until(client, next_start);
		now = wan_monotonic_ns();
		if (stop_requested || (duration_ns && now - run_start >= duration_ns))
			break;

		client->trials[trial].start_offset_ns = now - run_start;
		client->started_trials = trial + 1;
		if (opts->waited_baseline)
			send_waited_baseline(client, trial);
		send_burst(client, trial);

		// A late trial starts the next one immediately instead of catching up
		next_start += interval_ns;
		now = wan_monotonic_ns();
		if (next_start < now)
			next_start = now;
	}

	wait_until(client, wan_monotonic_ns() + (uint64_t)opts->drain_ms * 1000000ULL);
	drain_replies(client);
}
