// SPDX-License-Identifier: GPL-2.0
#ifndef WAN_BURST_CLIENT_H
#define WAN_BURST_CLIENT_H

#include <netinet/in.h>
#include <signal.h>
#include <stdint.h>

#include "wan_common.h"

// Waited baseline, pipelined baseline and loaded probe, indexed by their wan_kind
#define PROBE_KINDS 3

// Send times and the client's receive times use the realtime clock, server times use the server's
struct probe_record {
	uint64_t sent_ns; // Read just before send()
	uint64_t kernel_rx_ns;
	uint64_t user_rx_ns; // Read after recvmsg() returned
	uint64_t server_rx_ns;
	uint64_t server_tx_ns;
	uint8_t received;
};

struct trial_record {
	uint64_t start_offset_ns; // Monotonic time since the start of the run
	uint64_t chaff_first_sent_ns;
	uint64_t chaff_last_sent_ns;
	uint32_t chaff_sent;
	struct probe_record probes[PROBE_KINDS];
};

struct client_options {
	const char *server;
	uint32_t echo_port;
	uint32_t chaff_port;
	uint32_t trials;
	uint32_t duration_s;
	uint32_t interval_us;
	uint32_t chaff;
	uint32_t chaff_gap_ns;
	int waited_baseline;
	uint32_t waited_timeout_ms;
	uint32_t drain_ms;
	uint32_t payload_bytes;
	const char *bind_address;
	const char *interface;
	const char *output;
	const char *label;
	int overwrite;
};

struct client {
	struct client_options opts;
	struct sockaddr_in server;
	struct sockaddr_in local;
	int probe_sock;
	int chaff_sock;
	uint32_t run_id;
	uint32_t started_trials;
	struct trial_record *trials;
	unsigned char packet[WAN_MAX_PAYLOAD_BYTES];
	uint64_t stray_replies;
	uint64_t duplicate_replies;
	uint64_t missing_timestamps;
	uint64_t send_errors;
};

extern volatile sig_atomic_t stop_requested;

// Sends the trials and collects replies until the trials, the duration or a signal end the run
void run_trials(struct client *client);

int write_csv(const struct client *client, const char *path);

int write_metadata(const struct client *client, const char *path, const char *status,
		uint64_t started_ns, uint64_t finished_ns);

#endif
