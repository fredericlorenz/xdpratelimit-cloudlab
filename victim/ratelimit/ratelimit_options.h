// SPDX-License-Identifier: GPL-2.0
// Command-line options of the XDP rate limiter loader
#ifndef RATELIMIT_OPTIONS_H
#define RATELIMIT_OPTIONS_H

#include "ratelimit.h"

struct map_mode_spec {
	enum rl_map_mode id;
	const char *name;
	enum bpf_map_type type;
	__u32 flags;
};

struct options {
	const char *ifname;
	const char *object_path;
	const struct map_mode_spec *map_mode;
	__u32 rate_pps;
	__u32 burst;
	__u32 entries;
	__u32 key_mode;
	__be32 target_saddr;
	int target_enabled;
	int detach;
	int replace;
	__u64 trial_id;
	int validate_senders;
	__be32 validation_daddr;
	__be16 validation_port;
	const char *validation_pin;
	__u32 validation_pps;
	__u32 validation_burst;
	int validation_tuning_set;
	__u32 sketch_rows;
	__u32 sketch_columns;
	__u64 sketch_seed;
	int sketch_seed_set;
	__u32 protpen_table_buckets;
	__u32 protpen_table_ways;
	__u64 protpen_table_seed;
	__u64 protpen_table_seed_high;
	int protpen_table_ways_set;
	int protpen_table_seed_set;
	__be32 client_sources[RL_CLIENT_SLOTS];
	__u32 client_count;
};

extern const struct map_mode_spec map_modes[];

void usage(const char *program);

int parse_options(int argc, char **argv, struct options *options);

#endif // RATELIMIT_OPTIONS_H
