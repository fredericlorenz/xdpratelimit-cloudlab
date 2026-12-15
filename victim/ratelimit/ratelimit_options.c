// SPDX-License-Identifier: GPL-2.0
#include <errno.h>
#include <getopt.h>
#include <limits.h>
#include <arpa/inet.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ratelimit_options.h"

const struct map_mode_spec map_modes[] = {
	{ RL_MAP_SHARED_GLOBAL, "shared-global", BPF_MAP_TYPE_LRU_HASH, 0 },
	{ RL_MAP_SHARED_LOCAL, "shared-local", BPF_MAP_TYPE_LRU_HASH, BPF_F_NO_COMMON_LRU },
	{ RL_MAP_PERCPU_GLOBAL, "percpu-global", BPF_MAP_TYPE_LRU_PERCPU_HASH, 0 },
	{ RL_MAP_PERCPU_LOCAL, "percpu-local", BPF_MAP_TYPE_LRU_PERCPU_HASH, BPF_F_NO_COMMON_LRU },
	{ RL_MAP_HASH_SHARED, "hash-shared", BPF_MAP_TYPE_HASH, 0 },
	{ RL_MAP_HASH_PERCPU, "hash-percpu", BPF_MAP_TYPE_PERCPU_HASH, 0 },
};

static const struct map_mode_spec *find_map_mode(const char *name) {
	for (size_t i = 0; i < sizeof(map_modes) / sizeof(map_modes[0]); i++) {
		if (strcmp(name, map_modes[i].name) == 0)
			return &map_modes[i];
	}
	return NULL;
}

void usage(const char *program) {
	fprintf(stderr,
			"Usage: %s --interface IFACE [OPTIONS]\n"
			"       %s --interface IFACE --detach\n\n"
			"Options:\n"
			"  -i, --interface IFACE   XDP interface (required)\n"
			"  -r, --rate PPS          Sustained packets/s per key (default: 100)\n"
			"  -b, --burst PACKETS     Immediate packet allowance (default: 10)\n"
			"  -n, --entries COUNT     Maximum map keys (default: 1024)\n"
			"  -k, --key source|flow   Source-IP or IPv4 5-tuple key (default: source)\n"
			"  -m, --map-mode MODE     Map organization (default: percpu-local)\n"
			"      Modes: shared-global, shared-local, percpu-global, percpu-local,\n"
			"             hash-shared, hash-percpu\n"
			"  -o, --object PATH       BPF object (default: ratelimit.bpf.o)\n"
			"      --target-source IP  Audit this source across rl_state evictions\n"
			"      --trial-id ID       Positive integer identity (required with target audit)\n"
			"      --validate-senders  Validate source reachability before new state\n"
			"      --validation-address IP  Protected IPv4 destination\n"
			"      --validation-port PORT  UDP challenge port\n"
			"      --validation-pin PATH  bpffs pin for temporary admission permits\n"
			"      --validation-pps PPS   Global challenge packet rate (default: 100)\n"
			"      --validation-burst N   Global challenge burst (default: 20)\n"
			"      --sketch-rows N      Penalty-sketch rows (1..4; disabled by default)\n"
			"      --sketch-columns N   Power-of-two cells per row (16..65536)\n"
			"      --sketch-seed N      Optional reproducible hash seed (random by default)\n"
			"      --protpen-table-buckets N  Power-of-two protected-table buckets (off by "
			"default)\n"
			"      --protpen-table-ways N     Active slots per bucket (1..8; default: 4)\n"
			"      --protpen-table-seed N     Optional reproducible bucket hash seed\n"
			"      --client-source IP          Count XDP decisions for this source (up to 4)\n"
			"      --replace           Replace an existing native-XDP program\n"
			"      --detach            Detach the native-XDP program\n"
			"  -h, --help              Show this help\n",
			program, program);
}

static int parse_u32(const char *text, __u32 *value) {
	char *end = NULL;
	unsigned long parsed;

	errno = 0;
	parsed = strtoul(text, &end, 10);
	if (errno || !end || *end != '\0' || parsed == 0 || parsed > UINT_MAX)
		return -1;
	*value = (__u32)parsed;
	return 0;
}

static int parse_u64(const char *text, __u64 *value) {
	char *end = NULL;
	unsigned long long parsed;

	errno = 0;
	parsed = strtoull(text, &end, 10);
	if (errno || !*text || *end || *text == '-')
		return -1;
	*value = (__u64)parsed;
	return 0;
}

int parse_options(int argc, char **argv, struct options *options) {
	static const struct option long_options[] = {
		{ "interface", required_argument, NULL, 'i' },
		{ "rate", required_argument, NULL, 'r' },
		{ "burst", required_argument, NULL, 'b' },
		{ "entries", required_argument, NULL, 'n' },
		{ "key", required_argument, NULL, 'k' },
		{ "map-mode", required_argument, NULL, 'm' },
		{ "object", required_argument, NULL, 'o' },
		{ "replace", no_argument, NULL, 1000 },
		{ "detach", no_argument, NULL, 1001 },
		{ "target-source", required_argument, NULL, 1002 },
		{ "trial-id", required_argument, NULL, 1003 },
		{ "validate-senders", no_argument, NULL, 1004 },
		{ "validation-address", required_argument, NULL, 1005 },
		{ "validation-port", required_argument, NULL, 1006 },
		{ "validation-pin", required_argument, NULL, 1007 },
		{ "validation-pps", required_argument, NULL, 1008 },
		{ "validation-burst", required_argument, NULL, 1009 },
		{ "sketch-rows", required_argument, NULL, 1010 },
		{ "sketch-columns", required_argument, NULL, 1011 },
		{ "sketch-seed", required_argument, NULL, 1012 },
		{ "protpen-table-buckets", required_argument, NULL, 1020 },
		{ "protpen-table-ways", required_argument, NULL, 1021 },
		{ "protpen-table-seed", required_argument, NULL, 1022 },
		{ "client-source", required_argument, NULL, 1023 },
		{ "help", no_argument, NULL, 'h' },
		{},
	};
	int opt;

	while ((opt = getopt_long(argc, argv, "i:r:b:n:k:m:o:h", long_options, NULL)) != -1) {
		switch (opt) {
		case 'i':
			options->ifname = optarg;
			break;
		case 'r':
			if (parse_u32(optarg, &options->rate_pps))
				return -1;
			break;
		case 'b':
			if (parse_u32(optarg, &options->burst))
				return -1;
			break;
		case 'n':
			if (parse_u32(optarg, &options->entries))
				return -1;
			break;
		case 'k':
			if (strcmp(optarg, "source") == 0)
				options->key_mode = KEY_SADDR;
			else if (strcmp(optarg, "flow") == 0)
				options->key_mode = KEY_FLOW;
			else
				return -1;
			break;
		case 'm':
			options->map_mode = find_map_mode(optarg);
			if (!options->map_mode)
				return -1;
			break;
		case 'o':
			options->object_path = optarg;
			break;
		case 1000:
			options->replace = 1;
			break;
		case 1001:
			options->detach = 1;
			break;
		case 1002: {
			struct in_addr address;

			if (inet_pton(AF_INET, optarg, &address) != 1)
				return -1;
			options->target_saddr = address.s_addr;
			options->target_enabled = 1;
			break;
		}
		case 'h':
			usage(argv[0]);
			exit(EXIT_SUCCESS);
		case 1003: {
			char *end;
			errno = 0;
			options->trial_id = strtoull(optarg, &end, 10);
			if (errno || !*optarg || *end || *optarg == '-' || !options->trial_id)
				return -1;
			break;
		}
		case 1004:
			options->validate_senders = 1;
			break;
		case 1005: {
			struct in_addr address;
			if (inet_pton(AF_INET, optarg, &address) != 1)
				return -1;
			options->validation_daddr = address.s_addr;
			break;
		}
		case 1006: {
			__u32 port;
			if (parse_u32(optarg, &port) || port > UINT16_MAX)
				return -1;
			options->validation_port = htons((__u16)port);
			break;
		}
		case 1007:
			options->validation_pin = optarg;
			break;
		case 1008:
			if (parse_u32(optarg, &options->validation_pps))
				return -1;
			options->validation_tuning_set = 1;
			break;
		case 1009:
			if (parse_u32(optarg, &options->validation_burst))
				return -1;
			options->validation_tuning_set = 1;
			break;
		case 1010:
			if (parse_u32(optarg, &options->sketch_rows))
				return -1;
			break;
		case 1011:
			if (parse_u32(optarg, &options->sketch_columns))
				return -1;
			break;
		case 1012:
			if (parse_u64(optarg, &options->sketch_seed))
				return -1;
			options->sketch_seed_set = 1;
			break;
		case 1020:
			if (parse_u32(optarg, &options->protpen_table_buckets))
				return -1;
			break;
		case 1021:
			if (parse_u32(optarg, &options->protpen_table_ways))
				return -1;
			options->protpen_table_ways_set = 1;
			break;
		case 1022:
			if (parse_u64(optarg, &options->protpen_table_seed))
				return -1;
			options->protpen_table_seed_set = 1;
			break;
		case 1023: {
			struct in_addr address;
			if (options->client_count == RL_CLIENT_SLOTS ||
					inet_pton(AF_INET, optarg, &address) != 1 || !address.s_addr)
				return -1;
			for (__u32 i = 0; i < options->client_count; i++)
				if (options->client_sources[i] == address.s_addr)
					return -1;
			options->client_sources[options->client_count++] = address.s_addr;
			break;
		}
		default:
			return -1;
		}
	}

	if (!options->ifname || optind != argc || (options->target_enabled && !options->trial_id))
		return -1;

	if (options->validate_senders) {
		if (options->key_mode != KEY_SADDR)
			return -1;
		if (!options->validation_daddr || !options->validation_port)
			return -1;
		if (!options->validation_pin || options->validation_pin[0] != '/')
			return -1;
	} else {
		if (options->validation_daddr || options->validation_port)
			return -1;
		if (options->validation_pin || options->validation_tuning_set)
			return -1;
	}

	if (options->sketch_rows || options->sketch_columns || options->sketch_seed_set) {
		__u32 columns = options->sketch_columns;

		if (options->key_mode != KEY_SADDR || options->map_mode->id != RL_MAP_SHARED_LOCAL)
			return -1;
		if (options->sketch_rows < 1 || options->sketch_rows > RL_SKETCH_MAX_ROWS)
			return -1;
		if (columns < 16 || columns > RL_SKETCH_MAX_COLUMNS || (columns & (columns - 1)))
			return -1;
	}

	if (options->protpen_table_buckets) {
		__u32 buckets = options->protpen_table_buckets;
		__u32 ways = options->protpen_table_ways;

		if (options->key_mode != KEY_SADDR || options->map_mode->id != RL_MAP_SHARED_LOCAL)
			return -1;
		if (buckets > RL_PROTPEN_TABLE_MAX_BUCKETS || (buckets & (buckets - 1)))
			return -1;
		if (ways < 1 || ways > RL_PROTPEN_TABLE_MAX_WAYS)
			return -1;
	} else if (options->protpen_table_ways_set || options->protpen_table_seed_set) {
		return -1;
	}
	if (options->sketch_rows && options->protpen_table_buckets)
		return -1;
	return 0;
}
