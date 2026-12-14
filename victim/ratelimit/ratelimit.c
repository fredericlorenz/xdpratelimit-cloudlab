// SPDX-License-Identifier: GPL-2.0
#include <errno.h>
#include <getopt.h>
#include <inttypes.h>
#include <limits.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <unistd.h>

#include <linux/bpf.h>
#include <linux/if_link.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "ratelimit.h"

struct map_mode_spec {
	enum rl_map_mode id;
	const char *name;
	enum bpf_map_type type;
	__u32 flags;
};

static const struct map_mode_spec map_modes[] = {
	{ RL_MAP_SHARED_GLOBAL, "shared-global", BPF_MAP_TYPE_LRU_HASH, 0 },
	{ RL_MAP_SHARED_LOCAL, "shared-local", BPF_MAP_TYPE_LRU_HASH,
	  BPF_F_NO_COMMON_LRU },
	{ RL_MAP_PERCPU_GLOBAL, "percpu-global", BPF_MAP_TYPE_LRU_PERCPU_HASH, 0 },
	{ RL_MAP_PERCPU_LOCAL, "percpu-local", BPF_MAP_TYPE_LRU_PERCPU_HASH,
	  BPF_F_NO_COMMON_LRU },
	{ RL_MAP_HASH_SHARED, "hash-shared", BPF_MAP_TYPE_HASH, 0 },
	{ RL_MAP_HASH_PERCPU, "hash-percpu", BPF_MAP_TYPE_PERCPU_HASH, 0 },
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

static const struct map_mode_spec *find_map_mode(const char *name) {
	for (size_t i = 0; i < sizeof(map_modes) / sizeof(map_modes[0]); i++) {
		if (strcmp(name, map_modes[i].name) == 0)
			return &map_modes[i];
	}
	return NULL;
}

static void usage(const char *program) {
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
		"      --protpen-table-buckets N  Power-of-two protected-table buckets (off by default)\n"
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

static int parse_options(int argc, char **argv, struct options *options) {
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
				if (parse_u32(optarg, &options->rate_pps)) return -1;
				break;
			case 'b':
				if (parse_u32(optarg, &options->burst)) return -1;
				break;
			case 'n':
				if (parse_u32(optarg, &options->entries)) return -1;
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
				if (errno || !*optarg || *end || *optarg == '-' ||
				    !options->trial_id)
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
				if (parse_u32(optarg, &options->validation_pps)) return -1;
				options->validation_tuning_set = 1;
				break;
			case 1009:
				if (parse_u32(optarg, &options->validation_burst)) return -1;
				options->validation_tuning_set = 1;
				break;
			case 1010:
				if (parse_u32(optarg, &options->sketch_rows)) return -1;
				break;
			case 1011:
				if (parse_u32(optarg, &options->sketch_columns)) return -1;
				break;
			case 1012:
				if (parse_u64(optarg, &options->sketch_seed)) return -1;
				options->sketch_seed_set = 1;
				break;
			case 1020:
				if (parse_u32(optarg, &options->protpen_table_buckets)) return -1;
				break;
			case 1021:
				if (parse_u32(optarg, &options->protpen_table_ways)) return -1;
				options->protpen_table_ways_set = 1;
				break;
			case 1022:
				if (parse_u64(optarg, &options->protpen_table_seed)) return -1;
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

	if (!options->ifname || optind != argc ||
	    (options->target_enabled && !options->trial_id))
		return -1;
	if (options->validate_senders &&
	    (options->key_mode != KEY_SADDR || !options->validation_daddr ||
	     !options->validation_port || !options->validation_pin ||
	     options->validation_pin[0] != '/'))
		return -1;
	if (!options->validate_senders &&
	    (options->validation_daddr || options->validation_port ||
	     options->validation_pin || options->validation_tuning_set))
		return -1;
	if (options->sketch_rows || options->sketch_columns || options->sketch_seed_set) {
		if (options->key_mode != KEY_SADDR ||
		    options->map_mode->id != RL_MAP_SHARED_LOCAL ||
		    options->sketch_rows < 1 || options->sketch_rows > RL_SKETCH_MAX_ROWS ||
		    options->sketch_columns < 16 ||
		    options->sketch_columns > RL_SKETCH_MAX_COLUMNS ||
		    (options->sketch_columns & (options->sketch_columns - 1)))
			return -1;
	}
	if (options->protpen_table_buckets) {
		if (options->protpen_table_buckets > RL_PROTPEN_TABLE_MAX_BUCKETS ||
		    (options->protpen_table_buckets & (options->protpen_table_buckets - 1)) ||
		    options->protpen_table_ways < 1 ||
		    options->protpen_table_ways > RL_PROTPEN_TABLE_MAX_WAYS ||
		    options->key_mode != KEY_SADDR ||
		    options->map_mode->id != RL_MAP_SHARED_LOCAL)
			return -1;
	} else if (options->protpen_table_ways_set || options->protpen_table_seed_set) {
		return -1;
	}
	if (options->sketch_rows && options->protpen_table_buckets)
		return -1;
	return 0;
}

int main(int argc, char **argv) {
	struct options options = {
		.object_path = "ratelimit.bpf.o",
		.map_mode = &map_modes[RL_MAP_PERCPU_LOCAL],
		.rate_pps = 100,
		.burst = 10,
		.entries = 1024,
		.key_mode = KEY_SADDR,
		.validation_pps = 100,
		.validation_burst = 20,
		.protpen_table_ways = 4,
	};
	struct bpf_object *object = NULL;
	struct bpf_program *program;
	struct bpf_map *state_map;
	struct bpf_map *auth_map;
	struct bpf_map *sketch_map;
	struct bpf_map *sketch_guard_map;
	struct bpf_map *protpen_table_map;
	struct rl_config config;
	struct rl_auth_config auth_config = {};
	struct rl_protpen_table_config protpen_table_config = {};
	struct rl_client_observations client_observations = {};
	struct bpf_map_info state_info = {};
	__u32 state_info_size = sizeof(state_info);
	__u64 interval_ns;
	__u32 zero = 0;
	__u32 attach_flags;
	unsigned int ifindex;
	int config_fd;
	int protpen_table_config_fd;
	int client_observations_fd;
	int auth_config_fd;
	int program_fd;
	int err;
	int auth_pinned = 0;

	if (parse_options(argc, argv, &options)) {
		usage(argv[0]);
		return EXIT_FAILURE;
	}
	if ((options.sketch_rows || options.protpen_table_buckets) &&
	    strcmp(options.object_path, "ratelimit.bpf.o") != 0) {
		fprintf(stderr, "Protected modes select their own BPF object\n");
		return EXIT_FAILURE;
	}
	if (options.sketch_rows)
		options.object_path = "ratelimit_sketch.bpf.o";

	ifindex = if_nametoindex(options.ifname);
	if (!ifindex) {
		fprintf(stderr, "Unknown interface %s: %s\n", options.ifname, strerror(errno));
		return EXIT_FAILURE;
	}

	attach_flags = XDP_FLAGS_DRV_MODE;
	if (options.detach) {
		err = bpf_xdp_detach(ifindex, attach_flags, NULL);
		if (err) {
			fprintf(stderr, "Could not detach XDP from %s: %s\n",
				    options.ifname, strerror(-err));
			return EXIT_FAILURE;
		}
		printf("Detached native XDP from %s\n", options.ifname);
		return EXIT_SUCCESS;
	}

	interval_ns = RL_NSEC_PER_SEC / options.rate_pps;
	if (interval_ns == 0 || (__u64)(options.burst - 1) > UINT64_MAX / interval_ns) {
		fprintf(stderr, "Rate/burst combination is out of range\n");
		return EXIT_FAILURE;
	}
	if (options.sketch_rows && !options.sketch_seed_set) {
		ssize_t received = getrandom(&options.sketch_seed,
					     sizeof(options.sketch_seed), 0);
		if (received != (ssize_t)sizeof(options.sketch_seed)) {
			fprintf(stderr, "Could not generate sketch hash seed: %s\n",
				received < 0 ? strerror(errno) : "short read");
			return EXIT_FAILURE;
		}
	}
	if (options.validate_senders) {
		if (!options.validation_pps || !options.validation_burst) {
			fprintf(stderr, "Validation rate and burst must be positive\n");
			return EXIT_FAILURE;
		}
		__u64 auth_interval = RL_NSEC_PER_SEC / options.validation_pps;
		if (auth_interval == 0 ||
		    (__u64)(options.validation_burst - 1) > UINT64_MAX / auth_interval) {
			fprintf(stderr, "Validation rate/burst combination is out of range\n");
			return EXIT_FAILURE;
		}
		auth_config = (struct rl_auth_config) {
			.interval_ns = auth_interval,
			.tolerance_ns = (__u64)(options.validation_burst - 1) * auth_interval,
			.daddr = options.validation_daddr,
			.port = options.validation_port,
			.enabled = 1,
		};
	}
	if (options.protpen_table_buckets) {
		if (!options.protpen_table_seed_set) {
			__u64 key[2];
			ssize_t received = getrandom(key, sizeof(key), 0);
			if (received != (ssize_t)sizeof(key)) {
				fprintf(stderr, "Could not generate penalty-table seed: %s\n",
					received < 0 ? strerror(errno) : "short read");
				return EXIT_FAILURE;
			}
			options.protpen_table_seed = key[0];
			options.protpen_table_seed_high = key[1];
		} else {
			__u64 value = options.protpen_table_seed + 0x9e3779b97f4a7c15ULL;
			value = (value ^ (value >> 30)) * 0xbf58476d1ce4e5b9ULL;
			value = (value ^ (value >> 27)) * 0x94d049bb133111ebULL;
			options.protpen_table_seed_high = value ^ (value >> 31);
		}
		protpen_table_config = (struct rl_protpen_table_config) {
			.buckets = options.protpen_table_buckets,
			.ways = options.protpen_table_ways,
			.seed = options.protpen_table_seed,
			.seed_high = options.protpen_table_seed_high,
		};
	}
	config = (struct rl_config) {
		.interval_ns = interval_ns,
		.tolerance_ns = (__u64)(options.burst - 1) * interval_ns,
		.rate_pps = options.rate_pps,
		.burst = options.burst,
		.key_mode = options.key_mode,
		.map_mode = options.map_mode->id,
		.target_saddr = options.target_saddr,
		.target_enabled = options.target_enabled,
		.trial_id = options.trial_id,
		.sketch_rows = options.sketch_rows,
		.sketch_columns = options.sketch_columns,
		.sketch_seed = options.sketch_seed,
	};

	object = bpf_object__open_file(options.object_path, NULL);
	err = libbpf_get_error(object);
	if (err) {
		object = NULL;
		fprintf(stderr, "Could not open %s: %s\n", options.object_path, strerror(-err));
		goto out;
	}

	state_map = bpf_object__find_map_by_name(object, "rl_state");
	if (!state_map) {
		fprintf(stderr, "BPF object has no rl_state map\n");
		err = -ENOENT;
		goto out;
	}
	err = bpf_map__set_max_entries(state_map, options.entries);
	if (err) {
		fprintf(stderr, "Could not set map size: %s\n", strerror(-err));
		goto out;
	}
	err = bpf_map__set_type(state_map, options.map_mode->type);
	if (err) {
		fprintf(stderr, "Could not set map type: %s\n", strerror(-err));
		goto out;
	}
	err = bpf_map__set_map_flags(state_map, options.map_mode->flags);
	if (err) {
		fprintf(stderr, "Could not set map flags: %s\n", strerror(-err));
		goto out;
	}
	auth_map = bpf_object__find_map_by_name(object, "rl_auth");
	if (!auth_map) {
		fprintf(stderr, "BPF object has no rl_auth map\n");
		err = -ENOENT;
		goto out;
	}
	if (options.validate_senders) {
		err = bpf_map__set_max_entries(auth_map, options.entries);
		if (err) {
			fprintf(stderr, "Could not set admission-cache size: %s\n", strerror(-err));
			goto out;
		}
	}
	sketch_map = bpf_object__find_map_by_name(object, "rl_sketch_tat");
	sketch_guard_map = bpf_object__find_map_by_name(object, "rl_sketch_guard");
	if (!sketch_map || !sketch_guard_map) {
		fprintf(stderr, "BPF object has no sketch maps\n");
		err = -ENOENT;
		goto out;
	}
	if (options.sketch_rows) {
		err = bpf_map__set_max_entries(sketch_map,
			options.sketch_rows * options.sketch_columns);
		if (!err)
			err = bpf_map__set_max_entries(sketch_guard_map,
				options.sketch_columns);
		if (err) {
			fprintf(stderr, "Could not size sketch maps: %s\n", strerror(-err));
			goto out;
		}
	}
	protpen_table_map = bpf_object__find_map_by_name(object, "rl_protpen_tbl");
	if (!protpen_table_map) {
		fprintf(stderr, "BPF object has no penalty table\n");
		err = -ENOENT;
		goto out;
	}
	if (options.protpen_table_buckets) {
		err = bpf_map__set_max_entries(protpen_table_map, options.protpen_table_buckets);
		if (err) {
			fprintf(stderr, "Could not size penalty table: %s\n", strerror(-err));
			goto out;
		}
	}

	err = bpf_object__load(object);
	if (err) {
		fprintf(stderr, "Could not load BPF object: %s\n", strerror(-err));
		goto out;
	}
	err = bpf_obj_get_info_by_fd(bpf_map__fd(state_map), &state_info, &state_info_size);
	if (err) {
		err = -errno;
		fprintf(stderr, "Could not read actual state-map capacity: %s\n", strerror(errno));
		goto out;
	}

	config_fd = bpf_object__find_map_fd_by_name(object, "rl_config");
	if (config_fd < 0) {
		err = config_fd;
		fprintf(stderr, "Could not find config map: %s\n", strerror(-err));
		goto out;
	}
	err = bpf_map_update_elem(config_fd, &zero, &config, BPF_ANY);
	if (err) {
		err = -errno;
		fprintf(stderr, "Could not configure limiter: %s\n", strerror(errno));
		goto out;
	}
	for (__u32 i = 0; i < options.client_count; i++)
		client_observations.slots[i].source = options.client_sources[i];
	client_observations_fd = bpf_object__find_map_fd_by_name(object, "rl_client_obs");
	if (client_observations_fd < 0 ||
	    bpf_map_update_elem(client_observations_fd, &zero, &client_observations, BPF_ANY)) {
		err = client_observations_fd < 0 ? client_observations_fd : -errno;
		fprintf(stderr, "Could not configure client observations: %s\n", strerror(-err));
		goto out;
	}
	protpen_table_config_fd = bpf_object__find_map_fd_by_name(object, "rl_protpen_tcfg");
	if (protpen_table_config_fd < 0 ||
	    bpf_map_update_elem(protpen_table_config_fd, &zero, &protpen_table_config, BPF_ANY)) {
		err = protpen_table_config_fd < 0 ? protpen_table_config_fd : -errno;
		fprintf(stderr, "Could not configure penalty table: %s\n", strerror(-err));
		goto out;
	}
	auth_config_fd = bpf_object__find_map_fd_by_name(object, "rl_auth_cfg");
	if (auth_config_fd < 0) {
		err = auth_config_fd;
		fprintf(stderr, "Could not find auth config map: %s\n", strerror(-err));
		goto out;
	}
	err = bpf_map_update_elem(auth_config_fd, &zero, &auth_config, BPF_ANY);
	if (err) {
		err = -errno;
		fprintf(stderr, "Could not configure sender validation: %s\n", strerror(errno));
		goto out;
	}
	if (options.validate_senders) {
		err = bpf_map__pin(auth_map, options.validation_pin);
		if (err) {
			fprintf(stderr, "Could not pin admission map: %s\n", strerror(-err));
			goto out;
		}
		auth_pinned = 1;
	}

	program = bpf_object__find_program_by_name(object, "xdp_ratelimit");
	if (!program) {
		fprintf(stderr, "BPF object has no xdp_ratelimit program\n");
		err = -ENOENT;
		goto out;
	}
	program_fd = bpf_program__fd(program);
	if (!options.replace)
		attach_flags |= XDP_FLAGS_UPDATE_IF_NOEXIST;
	err = bpf_xdp_attach(ifindex, program_fd, attach_flags, NULL);
	if (err) {
		fprintf(stderr, "Could not attach native XDP to %s: %s%s\n",
			    options.ifname, strerror(-err),
			    options.replace ? "" : " (use --replace only if intentional)");
		goto out;
	}

	printf("Attached limiter to %s: rate=%u pps, burst=%u, entries=%u, "
	       "key=%s\n", options.ifname, options.rate_pps, options.burst,
	       options.entries,
	       options.key_mode == KEY_SADDR ? "source" : "flow");
	printf("Map mode: %s\n", options.map_mode->name);
	if (options.sketch_rows)
		printf("Penalty sketch: rows=%u columns=%u slots=%u seed=%llu; "
		       "drop overlapping packets\n", options.sketch_rows,
		       options.sketch_columns, options.sketch_rows * options.sketch_columns,
		       (unsigned long long)options.sketch_seed);
	if (options.protpen_table_buckets)
		printf("Penalty table: buckets=%u ways=%u seed=%llu seed_high=%llu raw_bytes=%zu\n",
		       options.protpen_table_buckets, options.protpen_table_ways,
		       (unsigned long long)options.protpen_table_seed,
		       (unsigned long long)options.protpen_table_seed_high,
		       (size_t)options.protpen_table_buckets * sizeof(struct rl_protpen_table_bucket));
	if (options.validate_senders)
		printf("Sender validation: %u control packets/s, burst %u; pin=%s\n",
		       options.validation_pps, options.validation_burst, options.validation_pin);
	int possible_cpus = libbpf_num_possible_cpus();
	printf("State capacity: requested=%u actual=%u keys; possible_cpus=%d\n",
	       options.entries, state_info.max_entries, possible_cpus);
	if ((options.map_mode->flags & BPF_F_NO_COMMON_LRU) && possible_cpus > 0)
		printf("Per-CPU LRU partition: %u keys\n",
		       state_info.max_entries / (__u32)possible_cpus);
	if (options.target_enabled) {
		char target[INET_ADDRSTRLEN];

		inet_ntop(AF_INET, &options.target_saddr, target, sizeof(target));
		printf("Target audit source: %s; trial_id=%llu\n", target,
		       (unsigned long long)options.trial_id);
	}
	err = 0;

out:
	if (err && auth_pinned && unlink(options.validation_pin))
		fprintf(stderr, "Could not remove admission pin %s: %s\n",
			options.validation_pin, strerror(errno));
	bpf_object__close(object);
	return err ? EXIT_FAILURE : EXIT_SUCCESS;
}
