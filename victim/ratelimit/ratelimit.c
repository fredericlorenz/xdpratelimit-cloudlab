// SPDX-License-Identifier: GPL-2.0
#include <errno.h>
#include <inttypes.h>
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
#include "ratelimit_options.h"

static int prepare_configs(struct options *options, struct rl_config *config,
		struct rl_auth_config *auth_config, struct rl_protpen_table_config *protpen_table_config) {
	__u64 interval_ns;

	interval_ns = RL_NSEC_PER_SEC / options->rate_pps;
	if (interval_ns == 0 || (__u64)(options->burst - 1) > UINT64_MAX / interval_ns) {
		fprintf(stderr, "Rate/burst combination is out of range\n");
		return -1;
	}

	if (options->sketch_rows && !options->sketch_seed_set) {
		ssize_t received = getrandom(&options->sketch_seed, sizeof(options->sketch_seed), 0);
		if (received != (ssize_t)sizeof(options->sketch_seed)) {
			fprintf(stderr, "Could not generate sketch hash seed: %s\n",
					received < 0 ? strerror(errno) : "short read");
			return -1;
		}
	}

	if (options->validate_senders) {
		if (!options->validation_pps || !options->validation_burst) {
			fprintf(stderr, "Validation rate and burst must be positive\n");
			return -1;
		}

		__u64 auth_interval = RL_NSEC_PER_SEC / options->validation_pps;
		if (auth_interval == 0 ||
				(__u64)(options->validation_burst - 1) > UINT64_MAX / auth_interval) {
			fprintf(stderr, "Validation rate/burst combination is out of range\n");
			return -1;
		}

		*auth_config = (struct rl_auth_config){
			.interval_ns = auth_interval,
			.tolerance_ns = (__u64)(options->validation_burst - 1) * auth_interval,
			.daddr = options->validation_daddr,
			.port = options->validation_port,
			.enabled = 1,
		};
	}

	if (options->protpen_table_buckets) {
		if (!options->protpen_table_seed_set) {
			__u64 key[2];
			ssize_t received = getrandom(key, sizeof(key), 0);
			if (received != (ssize_t)sizeof(key)) {
				fprintf(stderr, "Could not generate penalty-table seed: %s\n",
						received < 0 ? strerror(errno) : "short read");
				return -1;
			}
			options->protpen_table_seed = key[0];
			options->protpen_table_seed_high = key[1];
		} else {
			__u64 value = options->protpen_table_seed + 0x9e3779b97f4a7c15ULL;
			value = (value ^ (value >> 30)) * 0xbf58476d1ce4e5b9ULL;
			value = (value ^ (value >> 27)) * 0x94d049bb133111ebULL;
			options->protpen_table_seed_high = value ^ (value >> 31);
		}

		*protpen_table_config = (struct rl_protpen_table_config){
			.buckets = options->protpen_table_buckets,
			.ways = options->protpen_table_ways,
			.seed = options->protpen_table_seed,
			.seed_high = options->protpen_table_seed_high,
		};
	}

	*config = (struct rl_config){
		.interval_ns = interval_ns,
		.tolerance_ns = (__u64)(options->burst - 1) * interval_ns,
		.rate_pps = options->rate_pps,
		.burst = options->burst,
		.key_mode = options->key_mode,
		.map_mode = options->map_mode->id,
		.target_saddr = options->target_saddr,
		.target_enabled = options->target_enabled,
		.trial_id = options->trial_id,
		.sketch_rows = options->sketch_rows,
		.sketch_columns = options->sketch_columns,
		.sketch_seed = options->sketch_seed,
	};
	return 0;
}

static int load_object(const struct options *options, struct bpf_object **object_out,
		struct bpf_map **auth_map_out, struct bpf_map_info *state_info) {
	__u32 state_info_size = sizeof(*state_info);
	struct bpf_object *object;
	struct bpf_map *state_map;
	struct bpf_map *auth_map;
	struct bpf_map *sketch_map;
	struct bpf_map *sketch_guard_map;
	struct bpf_map *protpen_table_map;
	int err;

	object = bpf_object__open_file(options->object_path, NULL);
	err = libbpf_get_error(object);
	if (err) {
		fprintf(stderr, "Could not open %s: %s\n", options->object_path, strerror(-err));
		return err;
	}
	*object_out = object;

	state_map = bpf_object__find_map_by_name(object, "rl_state");
	if (!state_map) {
		fprintf(stderr, "BPF object has no rl_state map\n");
		return -ENOENT;
	}

	err = bpf_map__set_max_entries(state_map, options->entries);
	if (err) {
		fprintf(stderr, "Could not set map size: %s\n", strerror(-err));
		return err;
	}
	err = bpf_map__set_type(state_map, options->map_mode->type);
	if (err) {
		fprintf(stderr, "Could not set map type: %s\n", strerror(-err));
		return err;
	}
	err = bpf_map__set_map_flags(state_map, options->map_mode->flags);
	if (err) {
		fprintf(stderr, "Could not set map flags: %s\n", strerror(-err));
		return err;
	}

	auth_map = bpf_object__find_map_by_name(object, "rl_auth");
	if (!auth_map) {
		fprintf(stderr, "BPF object has no rl_auth map\n");
		return -ENOENT;
	}
	*auth_map_out = auth_map;
	if (options->validate_senders) {
		err = bpf_map__set_max_entries(auth_map, options->entries);
		if (err) {
			fprintf(stderr, "Could not set admission-cache size: %s\n", strerror(-err));
			return err;
		}
	}

	sketch_map = bpf_object__find_map_by_name(object, "rl_sketch_tat");
	sketch_guard_map = bpf_object__find_map_by_name(object, "rl_sketch_guard");
	if (!sketch_map || !sketch_guard_map) {
		fprintf(stderr, "BPF object has no sketch maps\n");
		return -ENOENT;
	}
	if (options->sketch_rows) {
		err = bpf_map__set_max_entries(sketch_map, options->sketch_rows * options->sketch_columns);
		if (!err)
			err = bpf_map__set_max_entries(sketch_guard_map, options->sketch_columns);
		if (err) {
			fprintf(stderr, "Could not size sketch maps: %s\n", strerror(-err));
			return err;
		}
	}

	protpen_table_map = bpf_object__find_map_by_name(object, "rl_protpen_tbl");
	if (!protpen_table_map) {
		fprintf(stderr, "BPF object has no penalty table\n");
		return -ENOENT;
	}
	if (options->protpen_table_buckets) {
		err = bpf_map__set_max_entries(protpen_table_map, options->protpen_table_buckets);
		if (err) {
			fprintf(stderr, "Could not size penalty table: %s\n", strerror(-err));
			return err;
		}
	}

	err = bpf_object__load(object);
	if (err) {
		fprintf(stderr, "Could not load BPF object: %s\n", strerror(-err));
		return err;
	}

	err = bpf_obj_get_info_by_fd(bpf_map__fd(state_map), state_info, &state_info_size);
	if (err) {
		err = -errno;
		fprintf(stderr, "Could not read actual state-map capacity: %s\n", strerror(errno));
		return err;
	}
	return 0;
}

static int configure_maps(struct bpf_object *object, const struct options *options,
		const struct rl_config *config, const struct rl_auth_config *auth_config,
		const struct rl_protpen_table_config *protpen_table_config) {
	struct rl_client_observations client_observations = {};
	__u32 zero = 0;
	int protpen_table_config_fd;
	int client_observations_fd;
	int auth_config_fd;
	int config_fd;
	int err;

	config_fd = bpf_object__find_map_fd_by_name(object, "rl_config");
	if (config_fd < 0) {
		err = config_fd;
		fprintf(stderr, "Could not find config map: %s\n", strerror(-err));
		return err;
	}

	err = bpf_map_update_elem(config_fd, &zero, config, BPF_ANY);
	if (err) {
		err = -errno;
		fprintf(stderr, "Could not configure limiter: %s\n", strerror(errno));
		return err;
	}

	for (__u32 i = 0; i < options->client_count; i++)
		client_observations.slots[i].source = options->client_sources[i];
	client_observations_fd = bpf_object__find_map_fd_by_name(object, "rl_client_obs");
	if (client_observations_fd < 0 ||
			bpf_map_update_elem(client_observations_fd, &zero, &client_observations, BPF_ANY)) {
		err = client_observations_fd < 0 ? client_observations_fd : -errno;
		fprintf(stderr, "Could not configure client observations: %s\n", strerror(-err));
		return err;
	}

	protpen_table_config_fd = bpf_object__find_map_fd_by_name(object, "rl_protpen_tcfg");
	if (protpen_table_config_fd < 0 ||
			bpf_map_update_elem(protpen_table_config_fd, &zero, protpen_table_config, BPF_ANY)) {
		err = protpen_table_config_fd < 0 ? protpen_table_config_fd : -errno;
		fprintf(stderr, "Could not configure penalty table: %s\n", strerror(-err));
		return err;
	}

	auth_config_fd = bpf_object__find_map_fd_by_name(object, "rl_auth_cfg");
	if (auth_config_fd < 0) {
		err = auth_config_fd;
		fprintf(stderr, "Could not find auth config map: %s\n", strerror(-err));
		return err;
	}
	err = bpf_map_update_elem(auth_config_fd, &zero, auth_config, BPF_ANY);
	if (err) {
		err = -errno;
		fprintf(stderr, "Could not configure sender validation: %s\n", strerror(errno));
		return err;
	}
	return 0;
}

static void print_summary(const struct options *options, const struct bpf_map_info *state_info) {
	printf("Attached limiter to %s: rate=%u pps, burst=%u, entries=%u, key=%s\n", options->ifname,
			options->rate_pps, options->burst, options->entries,
			options->key_mode == KEY_SADDR ? "source" : "flow");
	printf("Map mode: %s\n", options->map_mode->name);

	if (options->sketch_rows)
		printf("Penalty sketch: rows=%u columns=%u slots=%u seed=%llu; drop overlapping packets\n",
				options->sketch_rows, options->sketch_columns,
				options->sketch_rows * options->sketch_columns,
				(unsigned long long)options->sketch_seed);
	if (options->protpen_table_buckets)
		printf("Penalty table: buckets=%u ways=%u seed=%llu seed_high=%llu raw_bytes=%zu\n",
				options->protpen_table_buckets, options->protpen_table_ways,
				(unsigned long long)options->protpen_table_seed,
				(unsigned long long)options->protpen_table_seed_high,
				(size_t)options->protpen_table_buckets * sizeof(struct rl_protpen_table_bucket));
	if (options->validate_senders)
		printf("Sender validation: %u control packets/s, burst %u; pin=%s\n",
				options->validation_pps, options->validation_burst, options->validation_pin);

	int possible_cpus = libbpf_num_possible_cpus();
	printf("State capacity: requested=%u actual=%u keys; possible_cpus=%d\n", options->entries,
			state_info->max_entries, possible_cpus);
	if ((options->map_mode->flags & BPF_F_NO_COMMON_LRU) && possible_cpus > 0)
		printf("Per-CPU LRU partition: %u keys\n", state_info->max_entries / (__u32)possible_cpus);

	if (options->target_enabled) {
		char target[INET_ADDRSTRLEN];

		inet_ntop(AF_INET, &options->target_saddr, target, sizeof(target));
		printf("Target audit source: %s; trial_id=%llu\n", target,
				(unsigned long long)options->trial_id);
	}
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
	struct bpf_map *auth_map;
	struct rl_config config;
	struct rl_auth_config auth_config = {};
	struct rl_protpen_table_config protpen_table_config = {};
	struct bpf_map_info state_info = {};
	__u32 attach_flags;
	unsigned int ifindex;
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
			fprintf(stderr, "Could not detach XDP from %s: %s\n", options.ifname, strerror(-err));
			return EXIT_FAILURE;
		}
		printf("Detached native XDP from %s\n", options.ifname);
		return EXIT_SUCCESS;
	}

	if (prepare_configs(&options, &config, &auth_config, &protpen_table_config))
		return EXIT_FAILURE;

	err = load_object(&options, &object, &auth_map, &state_info);
	if (err)
		goto out;
	err = configure_maps(object, &options, &config, &auth_config, &protpen_table_config);
	if (err)
		goto out;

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
		fprintf(stderr, "Could not attach native XDP to %s: %s%s\n", options.ifname, strerror(-err),
				options.replace ? "" : " (use --replace only if intentional)");
		goto out;
	}

	print_summary(&options, &state_info);
	err = 0;

out:
	if (err && auth_pinned && unlink(options.validation_pin))
		fprintf(stderr, "Could not remove admission pin %s: %s\n", options.validation_pin,
				strerror(errno));
	bpf_object__close(object);
	return err ? EXIT_FAILURE : EXIT_SUCCESS;
}
