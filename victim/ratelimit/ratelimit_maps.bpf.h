// SPDX-License-Identifier: GPL-2.0
// Core maps and result codes of the XDP rate limiter
#ifndef RATELIMIT_MAPS_BPF_H
#define RATELIMIT_MAPS_BPF_H

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

#include "ratelimit.h"

#define IPV4_FRAGMENT_MASK 0x3fff // More-fragments flag and fragment offset
#define GCRA_CAS_RETRIES 8

// The ELF default is the vulnerable organization studied by the PoC. The
// userspace loader may override the type and flags before creating the map.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_PERCPU_HASH);
	__uint(max_entries, 1024); // Userspace may override before map creation
	__uint(map_flags, BPF_F_NO_COMMON_LRU);
	__type(key, struct rl_key);
	__type(value, struct rl_entry);
} rl_state SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct rl_client_observations);
} rl_client_obs SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct rl_config);
} rl_config SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct rl_stats);
} rl_stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, MAX_QUEUES);
	__type(key, __u32);
	__type(value, struct rl_stats);
} rl_queue_stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct rl_target_stats);
} rl_target_stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, MAX_TARGET_EVENTS);
	__type(key, __u32);
	__type(value, struct rl_target_event);
} rl_events SEC(".maps");

struct l4_ports {
	__be16 source;
	__be16 dest;
};

enum parse_result {
	PARSE_OK = 0,
	PARSE_BYPASS = 1,
	PARSE_DROP = 2,
};

enum limit_result {
	LIMIT_PASS = 0,
	LIMIT_RATE_DROP,
	LIMIT_CONTENTION_DROP,
	LIMIT_SKETCH_FAIL,
	LIMIT_PROTECTED,
};

#endif // RATELIMIT_MAPS_BPF_H
