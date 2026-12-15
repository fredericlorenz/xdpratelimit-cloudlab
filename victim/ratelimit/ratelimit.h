// SPDX-License-Identifier: GPL-2.0
// Types shared between the XDP program and the userspace loader
#ifndef RATELIMIT_H
#define RATELIMIT_H

#include <linux/types.h>
#include <linux/bpf.h>

#define MAX_QUEUES 64
#define MAX_TARGET_EVENTS 256
#define RL_NSEC_PER_SEC 1000000000ULL
#define RL_AUTH_PACKET_LEN 40
#define RL_SKETCH_MAX_ROWS 4
#define RL_SKETCH_MAX_COLUMNS 65536
#define RL_PROTPEN_TABLE_MAX_WAYS 8
#define RL_PROTPEN_TABLE_MAX_BUCKETS 65536
#define RL_PROTPEN_TABLE_TAT_MARK (1ULL << 63)
#define RL_CLIENT_SLOTS 4

enum key_mode {
	KEY_SADDR = 0, // One bucket per IPv4 source address
	KEY_FLOW = 1, // One bucket per (saddr, daddr, proto, sport, dport)
};

enum rl_map_mode {
	RL_MAP_SHARED_GLOBAL = 0,
	RL_MAP_SHARED_LOCAL,
	RL_MAP_PERCPU_GLOBAL,
	RL_MAP_PERCPU_LOCAL,
	RL_MAP_HASH_SHARED,
	RL_MAP_HASH_PERCPU,
};

// Fixed 16-byte key, fields not used by the active key mode stay zero
struct rl_key {
	__be32 saddr;
	__be32 daddr;
	__be16 sport;
	__be16 dport;
	__u8 proto;
	__u8 pad[3];
};

// Per-key state stored in the configured state map
struct rl_entry {
	__u64 tat;        // GCRA theoretical arrival time (ns, CLOCK_MONOTONIC)
	__u64 created_ns; // Changes when this entry is evicted and reinserted
	__u64 passed;
	__u64 dropped;
};

struct rl_protpen_table_config {
	__u32 buckets; // Zero disables the protected penalty table
	__u32 ways;    // Active slots per bucket, 1..RL_PROTPEN_TABLE_MAX_WAYS
	__u64 seed;
	__u64 seed_high; // Together, the two halves key the bucket hash
};

#define PROTPEN_TABLE_ROTL(value, shift) (((value) << (shift)) | ((value) >> (64 - (shift))))
#define PROTPEN_TABLE_SIPROUND()         \
	do {                                 \
		v0 += v1;                        \
		v1 = PROTPEN_TABLE_ROTL(v1, 13); \
		v1 ^= v0;                        \
		v0 = PROTPEN_TABLE_ROTL(v0, 32); \
		v2 += v3;                        \
		v3 = PROTPEN_TABLE_ROTL(v3, 16); \
		v3 ^= v2;                        \
		v0 += v3;                        \
		v3 = PROTPEN_TABLE_ROTL(v3, 21); \
		v3 ^= v0;                        \
		v2 += v1;                        \
		v1 = PROTPEN_TABLE_ROTL(v1, 17); \
		v1 ^= v2;                        \
		v2 = PROTPEN_TABLE_ROTL(v2, 32); \
	} while (0)

static inline __u64 protpen_table_hash(const struct rl_protpen_table_config *config, __be32 saddr) {
	__u64 v0 = config->seed ^ 0x736f6d6570736575ULL;
	__u64 v1 = config->seed_high ^ 0x646f72616e646f6dULL;
	__u64 v2 = config->seed ^ 0x6c7967656e657261ULL;
	__u64 v3 = config->seed_high ^ 0x7465646279746573ULL;
	__u64 message = (4ULL << 56) | (__u32)saddr;

	v3 ^= message;
	PROTPEN_TABLE_SIPROUND();
	PROTPEN_TABLE_SIPROUND();
	v0 ^= message;
	v2 ^= 0xff;
	PROTPEN_TABLE_SIPROUND();
	PROTPEN_TABLE_SIPROUND();
	PROTPEN_TABLE_SIPROUND();
	PROTPEN_TABLE_SIPROUND();
	return v0 ^ v1 ^ v2 ^ v3;
}

static inline __u32 protpen_table_bucket_index(const struct rl_protpen_table_config *config,
		__be32 saddr) {
	return protpen_table_hash(config, saddr) & (config->buckets - 1);
}

struct rl_protpen_table_slot {
	__be32 saddr;
	__u32 occupied;
	__u64 tat;
};

struct rl_protpen_table_bucket {
	struct bpf_spin_lock lock;
	__u32 migration_guard;
	struct rl_protpen_table_slot slots[RL_PROTPEN_TABLE_MAX_WAYS];
};

struct rl_protpen_table_stats {
	__u64 protected_pass;
	__u64 protected_drop;
	__u64 promotions;
	__u64 promotion_full;
	__u64 promotion_busy;
	__u64 guard_busy_drop;
	__u64 cold_miss_attempts;
	__u64 reused_recovered;
	__u64 errors;
};

struct rl_client_observation {
	__be32 source;
	__u32 pad;
	__u64 passed;
	__u64 dropped;
};

struct rl_client_observations {
	struct rl_client_observation slots[RL_CLIENT_SLOTS];
};

// Written by userspace before the XDP program is attached
struct rl_config {
	__u64 interval_ns;  // Spacing between packets at the configured rate
	__u64 tolerance_ns; // (burst - 1) * interval_ns
	__u32 rate_pps;
	__u32 burst;
	__u32 key_mode;
	__u32 map_mode;
	__be32 target_saddr; // Optional source monitored independently of rl_state
	__u32 target_enabled;
	__u64 trial_id; // Explicit identity shared with the sender summary
	__u32 sketch_rows; // Zero disables the protected timestamp sketch
	__u32 sketch_columns; // Power-of-two cells per row
	__u64 sketch_seed; // Stable for the lifetime of the sketch
};

// Separate from rl_config to preserve the existing experiment-audit ABI.
struct rl_auth_config {
	__u64 interval_ns;
	__u64 tolerance_ns;
	__be32 daddr;
	__be16 port;
	__u16 enabled;
};

struct rl_auth_stats {
	__u64 control_passed;
	__u64 control_dropped;
	__u64 new_key_rejected;
	__u64 permission_consumed;
};

// Persists independently of rl_state so target eviction does not erase evidence
struct rl_target_stats {
	__u64 first_created_ns;
	__u64 latest_created_ns;
	__u64 initializations;
	__u64 map_insertions;
	__u64 passed;
	__u64 dropped;
	__u32 first_cpu;
	__u32 latest_cpu;
	__u32 first_queue;
	__u32 latest_queue;
	__u64 event_count;
	__u64 event_overflow;
};

enum rl_audit_action {
	RL_AUDIT_PASS = 0,
	RL_AUDIT_RATE_DROP = 1,
	RL_AUDIT_CONTENTION_DROP = 2,
	RL_AUDIT_INITIALIZE = 3,
	RL_AUDIT_INSERT_FAIL = 4,
	RL_AUDIT_AUTH_DROP = 5,
	RL_AUDIT_PROTPEN_TABLE_PROMOTE = 6,
	RL_AUDIT_PROTPEN_TABLE_PASS = 7,
	RL_AUDIT_PROTPEN_TABLE_DROP = 8,
	RL_AUDIT_PROTPEN_TABLE_FULL = 9,
	RL_AUDIT_PROTPEN_TABLE_BUSY = 10,
	RL_AUDIT_PROTPEN_TABLE_ERROR = 11,
	RL_AUDIT_PROTPEN_TABLE_GUARD_BUSY = 12,
	RL_AUDIT_SKETCH_DROP = 13,
	RL_AUDIT_SKETCH_BUSY = 14,
	RL_AUDIT_SKETCH_FAIL = 15,
	RL_AUDIT_SKETCH_INITIALIZE = 16,
};

// Bounded, non-evicting packet evidence. Read only after traffic has stopped.
struct rl_target_event {
	__u64 observed_ns;
	__u64 prior_tat_ns; // Exact GCRA TAT on a rate drop; before update on a pass
	__u64 created_ns;
	__u32 cpu;
	__u32 queue;
	__u32 action;
	__u32 inserted;
};

// Counters are kept per CPU, rl_queue_stats also indexes them by RX queue
struct rl_stats {
	__u64 rx;          // Non-validation packets seen by the program
	__u64 bypassed;    // Non-IPv4, malformed or unkeyable packets
	__u64 passed;
	__u64 dropped;
	__u64 new_entries; // Newly initialized CPU-local rate buckets
	__u64 map_inserts; // Successful new-key inserts into rl_state
	__u64 insert_fail; // Failed BPF_NOEXIST inserts (race or full non-LRU map)
	__u64 contention_drop; // CAS retry limit reached in a shared-value mode
	__u64 sketch_misses; // rl_state misses after guard admission, including unvalidated sources
	__u64 sketch_inherited; // Misses with a future sketch timestamp
	__u64 sketch_rate_drop; // Rate drops on rl_state misses
	__u64 sketch_busy_drop; // Any overlapping packet in the same guard partition
	__u64 sketch_fail_drop;
};

#endif // RATELIMIT_H
