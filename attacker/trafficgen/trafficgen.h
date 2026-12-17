// SPDX-License-Identifier: GPL-2.0
#ifndef TRAFFICGEN_H
#define TRAFFICGEN_H

#include <stdint.h>
#include <stddef.h>
#include <netinet/in.h>

#define RSS_KEY_LEN 128 // Maximum supported key length; four-tuple hashing uses 16 bytes
#define RSS_INDIR_MAX 4096
#define MAX_PACKET_LEN 1500
// IPv4 and transport headers plus the original 16-byte payload, default sizes.
#define TG_MIN_UDP_PACKET_LEN 44
#define TG_MIN_TCP_PACKET_LEN 56
#define TG_MAX_TIMING_PROBES 16
#define TG_MAX_RX_QUEUES 64
#define TG_QUEUE_UNKNOWN UINT32_MAX

enum tg_key_mode {
	TG_KEY_SOURCE = 0, // Vary saddr, steer with sport
	TG_KEY_FLOW = 1, // Fixed saddr, vary (sport, dport)
};

enum tg_proto {
	TG_PROTO_UDP = IPPROTO_UDP,
	TG_PROTO_TCP = IPPROTO_TCP,
};

enum rss_input_transform {
	RSS_XFRM_NONE = 0,
	RSS_XFRM_SYMMETRIC_OR_XOR,
};

struct rss_config {
	uint8_t key[RSS_KEY_LEN];
	uint32_t indir[RSS_INDIR_MAX];
	size_t indir_len;
	enum rss_input_transform input_transform;
	int loaded;
};

struct flow_tuple {
	uint32_t saddr_be;
	uint32_t daddr_be;
	uint16_t sport_be;
	uint16_t dport_be;
	uint8_t proto;
	uint32_t predicted_queue;
};

// Options of the timing profile
struct timing_options {
	uint32_t trials; // Trials or blind candidates per pass
	uint32_t timeout_ms; // Echo timeout for loaded probes
	uint32_t anchor_timeout_ms; // Echo timeout for warm-up, conditioning and baseline probes
	uint32_t interval_ms; // Pause between trials
	uint16_t burst_dport; // Closed UDP port that receives the bursts
	uint64_t seed; // Seeds the trial classes
	int fresh_keys; // Use a disjoint burst-key set for every trial
	int blind_candidates; // Measure candidates without steering them by RSS class
	int paired_trials; // Randomize one same and one different trial per pair
	uint64_t order_seed; // Shuffles fresh-key candidate order, 0 keeps index order
	uint32_t prefill_keys; // Blind keys sent once to fill the limiter map
	int probe_at_end; // Send the whole burst before the loaded probe
	uint32_t loaded_probes; // Probes spread through each single-key burst
	uint32_t passes; // Measurements of the blind candidate pool per run
	int adjacent_passes; // Repeat each candidate back to back instead of per pass
};

struct tg_options {
	const char *ifname;
	const char *rss_file;
	const char *profile_name;
	uint32_t src_ip_be;      // Base source IP (eg. 10.77.0.2)
	uint32_t dst_ip_be;      // Victim IP (eg. 10.77.0.1)
	uint16_t base_sport;     // Used by 'probe' profile
	uint16_t base_dport;     // Destination port
	enum tg_key_mode key_mode;
	enum tg_proto proto;
	int target_queue;        // 0..N-1 for steered, -1 for any
	uint32_t num_keys;       // Number of unique keys (K)
	uint32_t pkts_per_key;   // Packets sent per key (1 vs 2+)
	uint32_t packet_size;    // IPv4 packet size, excluding the Ethernet header
	uint32_t rate_pps;       // 0 = unthrottled burst, >0 = paced pps
	uint32_t warmup_pkts;    // Target packets sent before eviction traffic
	uint32_t retry_pkts;     // Target packets sent after eviction traffic
	uint32_t deadline_ms;    // Maximum warmup-to-retry duration for attack mode
	struct timing_options timing;
	const char *summary_file; // Optional JSON result path for attack or timing mode
	int dry_run;             // Print generated tuples & queues without sending
	uint64_t trial_id;        // Identity of the fresh victim attachment
	const char *chaff_profile; // attack chaff generator: steered or random
	int interleave;           // Round-robin packets across generated tuples
	uint32_t flow_seed;       // Reproducible starting point for generated flows
	uint32_t prefill_sources; // Attack: other sources on the target queue sent before the warmup
	uint32_t prefill_pkts;    // Attack: packets per prefill source
	uint32_t during_pkts;     // Attack: target packets spread through each chaff phase
	uint32_t cycles;          // Attack: chaff and retry phases, each with fresh chaff keys
	uint32_t cycle_gap_ms;    // Attack: pause between one cycle's retry and the next chaff
};

struct workload_result {
	size_t intended;
	size_t sent;
	uint64_t start_ns;
	uint64_t end_ns;
};

struct attack_result {
	uint32_t target_queue;
	uint16_t target_source_port;
	uint32_t cycles;
	size_t prefill_intended;
	size_t prefill_sent;
	size_t warmup_intended;
	size_t warmup_sent;
	size_t chaff_intended;
	size_t chaff_sent;
	size_t during_intended;
	size_t during_sent;
	size_t retry_intended;
	size_t retry_sent;
	uint64_t start_ns;
	uint64_t prefill_end_ns;
	uint64_t warmup_end_ns;
	uint64_t chaff_end_ns; // End of the last cycle's chaff
	uint64_t retry_end_ns;
	uint64_t deadline_ns;
	int within_deadline;
};

struct timing_sample {
	uint32_t trial;
	uint32_t candidate_index; // Fresh-key slot measured at this trial position
	uint32_t pass; // Which measurement of this candidate within the run
	uint32_t burst_queue;
	uint32_t candidate_saddr_be;
	uint16_t candidate_sport_be;
	uint16_t candidate_dport_be;
	uint64_t baseline_rtt_ns;
	uint64_t loaded_rtt_ns;
	uint64_t baseline_kernel_rtt_ns; // 0 without a kernel receive timestamp
	uint64_t loaded_kernel_rtt_ns;
	uint64_t retry_started_ns;
	uint64_t burst_started_ns;
	uint64_t burst_finished_ns;
	int same_queue;
	int baseline_received;
	int loaded_received;
	uint32_t loaded_probes_sent;
	uint32_t loaded_probes_received;
	uint32_t loaded_sequences[TG_MAX_TIMING_PROBES];
	uint64_t loaded_rtts_ns[TG_MAX_TIMING_PROBES];
	uint64_t loaded_kernel_rtts_ns[TG_MAX_TIMING_PROBES]; // 0 without a kernel timestamp
	uint8_t loaded_probe_received[TG_MAX_TIMING_PROBES];
};

struct timing_result {
	uint32_t probe_queue;
	uint32_t comparison_queue;
	uint32_t comparison_queues[TG_MAX_RX_QUEUES];
	uint32_t comparison_queue_count;
	uint32_t trials;
	uint32_t burst_keys;
	uint32_t packets_per_key;
	uint64_t seed;
	int fresh_keys;
	int paired_trials;
	int blind_candidates;
	uint32_t warmup_packets;
	uint32_t probe_packets_per_trial;
	uint64_t order_seed;
	uint32_t prefill_keys;
	int probe_at_end;
	uint32_t loaded_probes;
	uint32_t passes;
	int adjacent_passes;
	uint32_t prefill_packets_sent;
	uint64_t prefill_started_ns;
	uint64_t prefill_finished_ns;
	uint32_t prefill_queue_packets[TG_MAX_RX_QUEUES];
	struct timing_sample *samples;
};

// Burst tuples for the timing oracle. Without blind candidates, other_queues holds one block per
// comparison queue. With fresh keys, every trial has its own keys within each block.
struct timing_bursts {
	const struct flow_tuple *same_queue; // Same-queue bursts or the blind candidates
	const struct flow_tuple *other_queues;
	uint32_t other_queue_count; // At most TG_MAX_RX_QUEUES
	size_t tuples_per_trial; // Keys in one burst
	const struct flow_tuple *prefill; // prefill_keys tuples, NULL without prefill
};

// Pluggable Traffic Profile Interface
struct traffic_profile {
	const char *name;
	const char *description;
	int (*generate_tuples)(const struct tg_options *opts, const struct rss_config *rss,
			struct flow_tuple *out_tuples);
};

// rss.c
int rss_load_file(const char *path, struct rss_config *rss);

uint32_t rss_toeplitz_hash(uint32_t saddr_be, uint32_t daddr_be, uint16_t sport_be,
		uint16_t dport_be, const uint8_t *key);

uint32_t rss_predict_queue(const struct rss_config *rss, uint32_t saddr_be, uint32_t daddr_be,
		uint16_t sport_be, uint16_t dport_be);

int rss_has_queue(const struct rss_config *rss, uint32_t queue);

// profiles.c
const struct traffic_profile *find_profile(const char *name);

void list_profiles(void);

// Fills out with opts->prefill_sources keys from 10.200.0.0/16, steered to the target queue
int generate_prefill_tuples(const struct tg_options *opts, const struct rss_config *rss,
		struct flow_tuple *out);

// net_tx.c
int net_transmit_workload(const struct tg_options *opts, const struct flow_tuple *tuples,
		size_t num_tuples, struct workload_result *result);

// chaff holds opts->cycles blocks of num_chaff fresh keys, one block per cycle
int net_transmit_attack(const struct tg_options *opts, const struct flow_tuple *target,
		const struct flow_tuple *prefill, size_t num_prefill, const struct flow_tuple *chaff,
		size_t num_chaff, struct attack_result *result);

// timing_oracle.c
int net_run_timing_oracle(const struct tg_options *opts, const struct flow_tuple *probe,
		const struct timing_bursts *bursts, struct timing_result *result);

#endif
