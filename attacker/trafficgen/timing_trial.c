// SPDX-License-Identifier: GPL-2.0
#include <stdio.h>

#include "timing_internal.h"

// Probe phases within one trial. Loaded probe k uses phase PHASE_LOADED + k.
enum timing_probe_phase {
	PHASE_CONDITIONING = 0,
	PHASE_BASELINE = 1,
	PHASE_LOADED = 2,
};

// Warm-up probes use trial UINT32_MAX, which no measured trial reaches.
int warm_up_timing_probe(struct timing_run *run, uint32_t probes) {
	for (uint32_t i = 0; i < probes; i++) {
		struct probe_rtt ignored;

		if (measure_probe(run->probe_sock, run->sequence++, UINT32_MAX, i,
					run->opts->timing.anchor_timeout_ms, &ignored, NULL) <= 0) {
			fprintf(stderr, "UDP echo warmup failed. Is the echo endpoint running?\n");
			return -1;
		}
	}

	return 0;
}

// A lost conditioning probe aborts the run. A lost baseline probe is recorded as missing.
int measure_trial_baseline(struct timing_run *run, uint32_t trial, struct timing_sample *sample) {
	uint32_t timeout_ms = run->opts->timing.anchor_timeout_ms;
	struct probe_rtt conditioning;
	struct probe_rtt baseline = {};
	int received;

	received = measure_probe(run->probe_sock, run->sequence++, trial, PHASE_CONDITIONING,
			timeout_ms, &conditioning, NULL);
	if (received <= 0) {
		fprintf(stderr, "Timing conditioning probe failed\n");
		return -1;
	}

	received = measure_probe(run->probe_sock, run->sequence++, trial, PHASE_BASELINE, timeout_ms,
			&baseline, NULL);
	if (received < 0)
		return -1;

	sample->baseline_received = received;
	sample->baseline_rtt_ns = baseline.user_ns;
	sample->baseline_kernel_rtt_ns = baseline.kernel_ns;

	return 0;
}

static int report_incomplete_burst(void) {
	fprintf(stderr, "Timing burst transmission was incomplete\n");

	return -1;
}

static int receive_loaded_probe(struct timing_run *run, const struct timing_probe_payload *payload,
		const struct probe_time *started, struct timing_sample *sample) {
	struct probe_rtt rtt = {};
	int received;

	received = receive_matching_probe(run->probe_sock, payload, run->opts->timing.timeout_ms,
			started, &rtt);
	if (received < 0)
		return -1;

	sample->loaded_received = received;
	sample->loaded_rtt_ns = rtt.user_ns;
	sample->loaded_kernel_rtt_ns = rtt.kernel_ns;

	return 0;
}

// The whole burst precedes the probe, so a same-queue probe waits behind all of it. Kernel receive
// timestamps keep the RTT honest.
static int run_probe_after_burst(struct timing_run *run, const struct flow_tuple *burst,
		uint32_t trial, struct timing_sample *sample) {
	struct timing_probe_payload payload;
	struct probe_time started;
	ssize_t sent;

	sample->burst_started_ns = monotonic_ns();
	sent = send_sequence(&run->tx, burst, run->burst_tuples, run->opts->pkts_per_key, 0);
	sample->burst_finished_ns = monotonic_ns();
	if (sent < 0 || (size_t)sent != run->burst_packets)
		return report_incomplete_burst();

	if (start_probe(run->probe_sock, run->sequence++, trial, PHASE_LOADED, &payload, &started) != 0)
		return -1;

	sample->retry_started_ns = started.monotonic_ns;

	return receive_loaded_probe(run, &payload, &started, sample);
}

// Sends half of the burst, the probe, then the other half. Several keys split by key, a single key
// splits its repetitions.
static int run_probe_mid_burst(struct timing_run *run, const struct flow_tuple *burst,
		uint32_t trial, struct timing_sample *sample) {
	uint32_t packets = run->opts->pkts_per_key;
	size_t tuples = run->burst_tuples;
	struct timing_probe_payload payload;
	struct probe_time started;
	size_t first_tuples = 1;
	size_t second_tuples = 1;
	uint32_t first_repetitions = packets / 2;
	uint32_t second_repetitions = packets - first_repetitions;
	ssize_t first_sent;
	ssize_t second_sent;

	if (tuples > 1) {
		first_tuples = tuples / 2;
		second_tuples = tuples - first_tuples;
		first_repetitions = packets;
		second_repetitions = packets;
	}

	sample->burst_started_ns = monotonic_ns();
	first_sent = send_sequence(&run->tx, burst, first_tuples, first_repetitions, 0);
	if (first_sent < 0)
		return -1;

	if (start_probe(run->probe_sock, run->sequence++, trial, PHASE_LOADED, &payload, &started) != 0)
		return -1;

	sample->retry_started_ns = started.monotonic_ns;
	second_sent = send_sequence(&run->tx, burst + tuples - second_tuples, second_tuples,
			second_repetitions, 0);
	sample->burst_finished_ns = monotonic_ns();
	if (second_sent < 0 || (size_t)(first_sent + second_sent) != run->burst_packets)
		return report_incomplete_burst();

	return receive_loaded_probe(run, &payload, &started, sample);
}

// Splits a single-key burst into loaded_probes + 1 parts and sends a probe after each of the first
// loaded_probes parts. With 16 packets and three probes, the probes follow packets 4, 8 and 12.
static int run_probes_within_burst(struct timing_run *run, const struct flow_tuple *burst,
		uint32_t trial, struct timing_sample *sample) {
	struct timing_probe_payload payloads[TG_MAX_TIMING_PROBES];
	struct probe_time started[TG_MAX_TIMING_PROBES] = {};
	uint32_t probes = run->opts->timing.loaded_probes;
	uint32_t packets = run->opts->pkts_per_key;
	size_t sent_total = 0;
	int received;

	sample->burst_started_ns = monotonic_ns();
	for (uint32_t segment = 0; segment <= probes; segment++) {
		uint32_t begin = (uint32_t)((uint64_t)packets * segment / (probes + 1));
		uint32_t end = (uint32_t)((uint64_t)packets * (segment + 1) / (probes + 1));
		ssize_t sent = send_sequence(&run->tx, burst, 1, end - begin, 0);

		if (sent < 0)
			return -1;

		sent_total += (size_t)sent;
		if (segment == probes)
			break;

		sample->loaded_sequences[segment] = run->sequence++;
		if (start_probe(run->probe_sock, sample->loaded_sequences[segment], trial,
					PHASE_LOADED + segment, &payloads[segment], &started[segment]) != 0)
			return -1;
	}
	sample->burst_finished_ns = monotonic_ns();

	if (sent_total != run->burst_packets)
		return report_incomplete_burst();

	sample->loaded_probes_sent = probes;
	sample->retry_started_ns = started[0].monotonic_ns;
	received = receive_probe_batch(run->probe_sock, payloads, started, probes,
			run->opts->timing.timeout_ms, sample->loaded_rtts_ns, sample->loaded_kernel_rtts_ns,
			sample->loaded_probe_received);
	if (received < 0)
		return -1;

	// The single-probe fields repeat the first probe. It follows 1 / (probes + 1) of the burst
	// instead of half, so per-probe analysis uses the loaded_* arrays.
	sample->loaded_probes_received = (uint32_t)received;
	sample->loaded_received = sample->loaded_probe_received[0];
	sample->loaded_rtt_ns = sample->loaded_rtts_ns[0];
	sample->loaded_kernel_rtt_ns = sample->loaded_kernel_rtts_ns[0];

	return 0;
}

int run_loaded_trial(struct timing_run *run, const struct flow_tuple *burst, uint32_t trial,
		struct timing_sample *sample) {
	if (run->opts->timing.loaded_probes > 1)
		return run_probes_within_burst(run, burst, trial, sample);

	if (run->opts->timing.probe_at_end)
		return run_probe_after_burst(run, burst, trial, sample);

	return run_probe_mid_burst(run, burst, trial, sample);
}
