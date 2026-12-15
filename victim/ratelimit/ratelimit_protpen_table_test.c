// SPDX-License-Identifier: GPL-2.0
// Isolated kernel test-run checks; no XDP program is attached to a NIC.
#include <arpa/inet.h>
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

#include "ratelimit.h"

struct frame {
	struct ethhdr eth;
	struct iphdr ip;
	struct udphdr udp;
	uint8_t payload[16];
} __attribute__((packed));

struct worker {
	int program_fd;
	struct frame packet;
	int failed;
};

static int expect_packet(int program_fd, const struct frame *packet, __u32 expected) {
	static int run_index;
	LIBBPF_OPTS(bpf_test_run_opts, opts, .data_in = packet, .data_size_in = sizeof(*packet));

	int index = __sync_add_and_fetch(&run_index, 1);
	if (bpf_prog_test_run_opts(program_fd, &opts) || opts.retval != expected) {
		fprintf(stderr, "packet %d (source %u): expected XDP verdict %u, got %u\n", index,
				ntohl(packet->ip.saddr), expected, opts.retval);
		return -1;
	}
	return 0;
}

static void *run_worker(void *arg) {
	struct worker *worker = arg;

	for (int i = 0; i < 1000; i++) {
		if (expect_packet(worker->program_fd, &worker->packet, XDP_PASS)) {
			worker->failed = 1;
			break;
		}
	}
	return NULL;
}

static __u64 monotonic_ns(void) {
	struct timespec now;

	if (clock_gettime(CLOCK_MONOTONIC, &now))
		return 0;
	return (__u64)now.tv_sec * RL_NSEC_PER_SEC + now.tv_nsec;
}

static void set_source(struct frame *packet, struct rl_key *key, const char *address) {
	packet->ip.saddr = inet_addr(address);
	key->saddr = packet->ip.saddr;
}

// State shared by the sequential test stages
struct test_env {
	struct frame packet;
	struct rl_key key;
	struct rl_config config;
	int program_fd, state_fd, table_fd, config_fd;
	int auth_fd, stats_fd, client_fd;
	int cpus;
};

static int setup(struct test_env *env, const char *path, struct bpf_object **object_out) {
	struct bpf_object *object;
	struct bpf_map *state_map, *table_map;
	struct bpf_program *program;
	struct rl_protpen_table_config protpen_table_config = { .buckets = 1, .ways = 2, .seed = 1 };
	struct rl_client_observations clients = {};
	const __u32 zero = 0;
	int protpen_table_config_fd;

	env->packet.eth.h_proto = htons(ETH_P_IP);
	env->packet.ip.version = 4;
	env->packet.ip.ihl = 5;
	env->packet.ip.tot_len = htons(sizeof(env->packet) - sizeof(env->packet.eth));
	env->packet.ip.protocol = IPPROTO_UDP;
	env->packet.ip.daddr = inet_addr("192.0.2.1");
	env->packet.udp.source = htons(50000);
	env->packet.udp.dest = htons(1234);
	env->packet.udp.len = htons(sizeof(env->packet.udp) + sizeof(env->packet.payload));
	set_source(&env->packet, &env->key, "192.0.2.2");

	object = bpf_object__open_file(path, NULL);
	if (libbpf_get_error(object))
		return -1;
	*object_out = object;

	state_map = bpf_object__find_map_by_name(object, "rl_state");
	table_map = bpf_object__find_map_by_name(object, "rl_protpen_tbl");
	if (!state_map || !table_map || bpf_map__set_type(state_map, BPF_MAP_TYPE_LRU_HASH) ||
			bpf_map__set_max_entries(state_map, env->cpus * 16)) {
		fprintf(stderr, "could not configure test maps\n");
		return -1;
	}

	if (bpf_object__load(object)) {
		fprintf(stderr, "could not load test program\n");
		return -1;
	}

	program = bpf_object__find_program_by_name(object, "xdp_ratelimit");
	env->program_fd = program ? bpf_program__fd(program) : -1;
	env->state_fd = bpf_map__fd(state_map);
	env->table_fd = bpf_map__fd(table_map);
	env->config_fd = bpf_object__find_map_fd_by_name(object, "rl_config");
	protpen_table_config_fd = bpf_object__find_map_fd_by_name(object, "rl_protpen_tcfg");
	env->auth_fd = bpf_object__find_map_fd_by_name(object, "rl_auth_cfg");
	env->stats_fd = bpf_object__find_map_fd_by_name(object, "rl_protpen_tst");
	env->client_fd = bpf_object__find_map_fd_by_name(object, "rl_client_obs");

	if (env->program_fd < 0 || env->state_fd < 0 || env->table_fd < 0 || env->config_fd < 0)
		return -1;
	if (protpen_table_config_fd < 0 || env->auth_fd < 0 || env->stats_fd < 0 || env->client_fd < 0)
		return -1;

	if (bpf_map_update_elem(env->config_fd, &zero, &env->config, BPF_ANY))
		return -1;
	if (bpf_map_update_elem(protpen_table_config_fd, &zero, &protpen_table_config, BPF_ANY))
		return -1;
	clients.slots[0].source = env->key.saddr;
	if (bpf_map_update_elem(env->client_fd, &zero, &clients, BPF_ANY))
		return -1;
	return 0;
}

static int test_promotion_and_validation(struct test_env *env) {
	struct rl_protpen_table_bucket bucket = {};
	struct rl_client_observations clients = {};
	struct rl_auth_config auth = {};
	struct rl_entry state;
	const __u32 zero = 0;

	// An existing LRU hit does not need the bucket's migration guard.
	if (expect_packet(env->program_fd, &env->packet, XDP_PASS))
		return -1;
	if (bpf_map_lookup_elem(env->table_fd, &zero, &bucket))
		return -1;
	if (bpf_map_lookup_elem(env->client_fd, &zero, &clients))
		return -1;
	if (clients.slots[0].passed != 1 || clients.slots[0].dropped)
		return -1;

	bucket.migration_guard = 1;
	if (bpf_map_update_elem(env->table_fd, &zero, &bucket, BPF_ANY))
		return -1;
	set_source(&env->packet, &env->key, "192.0.2.7");
	if (expect_packet(env->program_fd, &env->packet, XDP_DROP))
		return -1;
	set_source(&env->packet, &env->key, "192.0.2.2");
	if (expect_packet(env->program_fd, &env->packet, XDP_PASS))
		return -1;

	bucket.migration_guard = 0;
	if (bpf_map_update_elem(env->table_fd, &zero, &bucket, BPF_ANY))
		return -1;
	if (expect_packet(env->program_fd, &env->packet, XDP_PASS))
		return -1;
	if (bpf_map_lookup_elem(env->table_fd, &zero, &bucket))
		return -1;
	if (bucket.slots[0].occupied || bucket.slots[1].occupied)
		return -1;

	// The first rate drop, not an earlier allowed packet, starts protection.
	if (expect_packet(env->program_fd, &env->packet, XDP_DROP))
		return -1;

	// Promotion moves the source from the LRU map into the table
	if (!bpf_map_lookup_elem(env->state_fd, &env->key, &state))
		return -1;
	if (bpf_map_lookup_elem(env->table_fd, &zero, &bucket))
		return -1;
	if (!bucket.slots[0].occupied || bucket.slots[0].saddr != env->key.saddr)
		return -1;

	if (expect_packet(env->program_fd, &env->packet, XDP_DROP))
		return -1;
	if (bpf_map_lookup_elem(env->client_fd, &zero, &clients) || clients.slots[0].dropped != 2)
		return -1;

	// A protected source does not need a new validation permit after promotion.
	auth.enabled = 1;
	auth.daddr = env->packet.ip.daddr;
	auth.port = env->packet.udp.dest;
	auth.interval_ns = RL_NSEC_PER_SEC;
	bucket.migration_guard = 1;
	if (bpf_map_update_elem(env->auth_fd, &zero, &auth, BPF_ANY))
		return -1;
	if (bpf_map_update_elem(env->table_fd, &zero, &bucket, BPF_ANY))
		return -1;
	if (expect_packet(env->program_fd, &env->packet, XDP_DROP))
		return -1;

	// An unvalidated cold source is rejected before competing for the guard.
	set_source(&env->packet, &env->key, "192.0.2.7");
	if (expect_packet(env->program_fd, &env->packet, XDP_DROP))
		return -1;
	bucket.migration_guard = 0;
	if (bpf_map_update_elem(env->table_fd, &zero, &bucket, BPF_ANY))
		return -1;
	auth.enabled = 0;
	if (bpf_map_update_elem(env->auth_fd, &zero, &auth, BPF_ANY))
		return -1;
	return 0;
}

static int test_full_bucket_and_reuse(struct test_env *env) {
	struct rl_protpen_table_bucket bucket;
	const __u32 zero = 0;

	set_source(&env->packet, &env->key, "192.0.2.3");
	for (int i = 0; i < 3; i++)
		if (expect_packet(env->program_fd, &env->packet, XDP_PASS))
			return -1;
	if (expect_packet(env->program_fd, &env->packet, XDP_DROP))
		return -1;

	set_source(&env->packet, &env->key, "192.0.2.4");
	for (int i = 0; i < 3; i++)
		if (expect_packet(env->program_fd, &env->packet, XDP_PASS))
			return -1;
	if (expect_packet(env->program_fd, &env->packet, XDP_DROP))
		return -1;

	set_source(&env->packet, &env->key, "192.0.2.5");
	if (expect_packet(env->program_fd, &env->packet, XDP_PASS))
		return -1;

	// Recovered slots can be reused without assigning debt to another source.
	if (bpf_map_lookup_elem(env->table_fd, &zero, &bucket))
		return -1;
	bucket.slots[0].tat = 0;
	if (bpf_map_update_elem(env->table_fd, &zero, &bucket, BPF_ANY))
		return -1;
	set_source(&env->packet, &env->key, "192.0.2.4");
	if (expect_packet(env->program_fd, &env->packet, XDP_DROP) ||
			bpf_map_lookup_elem(env->table_fd, &zero, &bucket) ||
			bucket.slots[0].saddr != env->key.saddr)
		return -1;
	return 0;
}

static int test_concurrency_and_recovery(struct test_env *env) {
	struct rl_protpen_table_bucket bucket;
	struct rl_protpen_table_stats *stats = NULL;
	struct rl_entry state;
	pthread_t threads[4];
	struct worker workers[4] = {};
	const __u32 zero = 0;
	__u64 initial_tat;
	int error = -1;

	// Concurrent protected passes must each advance the same exact timestamp.
	env->config.interval_ns = 10;
	env->config.tolerance_ns = 9999999990ULL;
	env->config.rate_pps = 100000000;
	env->config.burst = 1000000000;

	set_source(&env->packet, &env->key, "192.0.2.6");
	initial_tat = monotonic_ns();
	if (!initial_tat)
		goto out;
	initial_tat += 5 * RL_NSEC_PER_SEC;

	bucket = (struct rl_protpen_table_bucket){};
	bucket.slots[0] = (struct rl_protpen_table_slot){
		.saddr = env->key.saddr,
		.occupied = 1,
		.tat = initial_tat,
	};
	if (bpf_map_update_elem(env->config_fd, &zero, &env->config, BPF_ANY) ||
			bpf_map_update_elem(env->table_fd, &zero, &bucket, BPF_ANY))
		goto out;

	int started = 0;
	for (int i = 0; i < 4; i++) {
		workers[i].program_fd = env->program_fd;
		workers[i].packet = env->packet;
		if (pthread_create(&threads[i], NULL, run_worker, &workers[i]))
			goto join;
		started++;
	}

join:
	for (int i = 0; i < started; i++)
		pthread_join(threads[i], NULL);
	if (started != 4)
		goto out;
	if (bpf_map_lookup_elem(env->table_fd, &zero, &bucket) ||
			bucket.slots[0].tat != initial_tat + 40000)
		goto out;

	for (int i = 0; i < 4; i++)
		if (workers[i].failed)
			goto out;

	// An orphaned migration marker is harmless after its penalty recovered.
	set_source(&env->packet, &env->key, "192.0.2.8");
	state = (struct rl_entry){ .tat = RL_PROTPEN_TABLE_TAT_MARK | 1, .created_ns = 1 };
	if (bpf_map_update_elem(env->state_fd, &env->key, &state, BPF_ANY))
		goto out;
	if (expect_packet(env->program_fd, &env->packet, XDP_PASS))
		goto out;
	if (bpf_map_lookup_elem(env->state_fd, &env->key, &state) ||
			(state.tat & RL_PROTPEN_TABLE_TAT_MARK))
		goto out;

	stats = calloc(env->cpus, sizeof(*stats));
	if (!stats || bpf_map_lookup_elem(env->stats_fd, &zero, stats))
		goto out;

	__u64 promotions = 0, full = 0, reused = 0, guard_busy = 0;
	for (int i = 0; i < env->cpus; i++) {
		promotions += stats[i].promotions;
		full += stats[i].promotion_full;
		reused += stats[i].reused_recovered;
		guard_busy += stats[i].guard_busy_drop;
	}
	if (promotions != 3 || full != 1 || reused != 1 || guard_busy != 1)
		goto out;
	error = 0;

out:
	free(stats);
	return error;
}

int main(int argc, char **argv) {
	struct bpf_object *object = NULL;
	struct test_env env = {
		.config = {
			.interval_ns = RL_NSEC_PER_SEC,
			.tolerance_ns = 2 * RL_NSEC_PER_SEC,
			.rate_pps = 1,
			.burst = 3,
			.key_mode = KEY_SADDR,
			.map_mode = RL_MAP_SHARED_LOCAL,
		},
		.cpus = libbpf_num_possible_cpus(),
	};
	int error = 1;

	if (argc != 2 || env.cpus < 1 || env.cpus > INT32_MAX / 16) {
		fprintf(stderr, "usage: %s BPF_OBJECT\n", argv[0]);
		return 2;
	}

	struct rl_protpen_table_config hash_vector = {
		.seed = 0x0706050403020100ULL,
		.seed_high = 0x0f0e0d0c0b0a0908ULL,
	};
	if (protpen_table_hash(&hash_vector, 0x03020100U) != 0xcf2794e0277187b7ULL)
		return 1;

	if (setup(&env, argv[1], &object))
		goto out;
	if (test_promotion_and_validation(&env) || test_full_bucket_and_reuse(&env) ||
			test_concurrency_and_recovery(&env))
		goto out;

	fprintf(stdout,
			"protected penalty table: exact lookup, full bucket, recovery, validation, "
			"concurrency passed\n");
	error = 0;

out:
	bpf_object__close(object);
	return error;
}
