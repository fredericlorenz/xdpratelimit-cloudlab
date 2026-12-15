// SPDX-License-Identifier: GPL-2.0
// Maps and result codes of the sketch, protected table and sender validation
#ifndef RATELIMIT_MITIGATION_MAPS_BPF_H
#define RATELIMIT_MITIGATION_MAPS_BPF_H

#include "ratelimit_maps.bpf.h"

#ifdef RL_SKETCH_VARIANT
#define SKETCH_ACTIVE(config) ((config)->sketch_rows)
#define TABLE_ACTIVE(config) 0
#define TABLE_VARIANT 0
#else
#define SKETCH_ACTIVE(config) 0
#define TABLE_ACTIVE(config) ((config)->buckets)
#define TABLE_VARIANT 1
#endif

// Every accepted source advances all its cells. Cells are never evicted.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1); // Loader sets rows * columns when enabled
	__type(key, __u32);
	__type(value, __u64);
} rl_sketch_tat SEC(".maps");

// Only one packet per first-row partition may access rl_state and the sketch.
// A later arrival drops instead of racing a miss against a state update.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1); // Loader sets columns when enabled
	__type(key, __u32);
	__type(value, __u32);
} rl_sketch_guard SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1); // Loader sets the bucket count when enabled
	__type(key, __u32);
	__type(value, struct rl_protpen_table_bucket);
} rl_protpen_tbl SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct rl_protpen_table_config);
} rl_protpen_tcfg SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct rl_protpen_table_stats);
} rl_protpen_tst SEC(".maps");

// A short-lived permission to create a global rl_state key, never an allowance.
// Eviction here only requires the sender to repeat validation.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 1024);
	__type(key, __be32);
	__type(value, __u64);
} rl_auth SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct rl_auth_config);
} rl_auth_cfg SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} rl_auth_gate SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct rl_auth_stats);
} rl_auth_stats SEC(".maps");

enum protpen_table_result {
	PROTPEN_TABLE_MISS = 0,
	PROTPEN_TABLE_PASS,
	PROTPEN_TABLE_DROP,
};

enum protpen_table_promotion_result {
	PROTPEN_TABLE_PROMOTION_OK = 0,
	PROTPEN_TABLE_PROMOTION_FULL,
	PROTPEN_TABLE_PROMOTION_RACE,
	PROTPEN_TABLE_PROMOTION_REUSED,
};

#endif // RATELIMIT_MITIGATION_MAPS_BPF_H
