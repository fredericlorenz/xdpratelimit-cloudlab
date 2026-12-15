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

int main(int argc, char **argv) {
	struct bpf_object *object;
	struct bpf_map *state_map, *table_map;
	struct bpf_program *program;
	struct frame packet = {};
	struct rl_key key = {};
	struct rl_entry state;
	struct rl_protpen_table_bucket bucket = {};
	struct rl_protpen_table_config protpen_table_config = { .buckets = 1, .ways = 2, .seed = 1 };
	struct rl_config config = {
		.interval_ns = RL_NSEC_PER_SEC,
		.tolerance_ns = 2 * RL_NSEC_PER_SEC,
		.rate_pps = 1,
		.burst = 3,
		.key_mode = KEY_SADDR,
		.map_mode = RL_MAP_SHARED_LOCAL,
	};
	struct rl_auth_config auth = {};
	struct rl_client_observations clients = {};
	struct rl_protpen_table_stats *stats = NULL;
	pthread_t threads[4];
	struct worker workers[4] = {};
	const __u32 zero = 0;
	int program_fd, state_fd, table_fd, config_fd, protpen_table_config_fd;
	int auth_fd, stats_fd, client_fd;
	int cpus = libbpf_num_possible_cpus();
	int error = 1;
	__u64 initial_tat;

	if (argc != 2 || cpus < 1 || cpus > INT32_MAX / 16) {
		fprintf(stderr, "usage: %s BPF_OBJECT\n", argv[0]);
		return 2;
	}
	struct rl_protpen_table_config hash_vector = {
		.seed = 0x0706050403020100ULL,
		.seed_high = 0x0f0e0d0c0b0a0908ULL,
	};
	if (protpen_table_hash(&hash_vector, 0x03020100U) != 0xcf2794e0277187b7ULL)
		return 1;
	packet.eth.h_proto = htons(ETH_P_IP);
	packet.ip.version = 4;
	packet.ip.ihl = 5;
	packet.ip.tot_len = htons(sizeof(packet) - sizeof(packet.eth));
	packet.ip.protocol = IPPROTO_UDP;
	packet.ip.daddr = inet_addr("192.0.2.1");
	packet.udp.source = htons(50000);
	packet.udp.dest = htons(1234);
	packet.udp.len = htons(sizeof(packet.udp) + sizeof(packet.payload));
	set_source(&packet, &key, "192.0.2.2");

	object = bpf_object__open_file(argv[1], NULL);
	if (libbpf_get_error(object))
		return 1;
	state_map = bpf_object__find_map_by_name(object, "rl_state");
	table_map = bpf_object__find_map_by_name(object, "rl_protpen_tbl");
	if (!state_map || !table_map || bpf_map__set_type(state_map, BPF_MAP_TYPE_LRU_HASH) ||
			bpf_map__set_max_entries(state_map, cpus * 16)) {
		fprintf(stderr, "could not configure test maps\n");
		goto out;
	}
	if (bpf_object__load(object)) {
		fprintf(stderr, "could not load test program\n");
		goto out;
	}
	program = bpf_object__find_program_by_name(object, "xdp_ratelimit");
	program_fd = program ? bpf_program__fd(program) : -1;
	state_fd = bpf_map__fd(state_map);
	table_fd = bpf_map__fd(table_map);
	config_fd = bpf_object__find_map_fd_by_name(object, "rl_config");
	protpen_table_config_fd = bpf_object__find_map_fd_by_name(object, "rl_protpen_tcfg");
	auth_fd = bpf_object__find_map_fd_by_name(object, "rl_auth_cfg");
	stats_fd = bpf_object__find_map_fd_by_name(object, "rl_protpen_tst");
	client_fd = bpf_object__find_map_fd_by_name(object, "rl_client_obs");
	if (program_fd < 0 || state_fd < 0 || table_fd < 0 || config_fd < 0)
		goto out;
	if (protpen_table_config_fd < 0 || auth_fd < 0 || stats_fd < 0 || client_fd < 0)
		goto out;
	if (bpf_map_update_elem(config_fd, &zero, &config, BPF_ANY))
		goto out;
	if (bpf_map_update_elem(protpen_table_config_fd, &zero, &protpen_table_config, BPF_ANY))
		goto out;
	clients.slots[0].source = key.saddr;
	if (bpf_map_update_elem(client_fd, &zero, &clients, BPF_ANY))
		goto out;

	// An existing LRU hit does not need the bucket's migration guard.
	if (expect_packet(program_fd, &packet, XDP_PASS))
		goto out;
	if (bpf_map_lookup_elem(table_fd, &zero, &bucket))
		goto out;
	if (bpf_map_lookup_elem(client_fd, &zero, &clients))
		goto out;
	if (clients.slots[0].passed != 1 || clients.slots[0].dropped)
		goto out;
	bucket.migration_guard = 1;
	if (bpf_map_update_elem(table_fd, &zero, &bucket, BPF_ANY))
		goto out;
	set_source(&packet, &key, "192.0.2.7");
	if (expect_packet(program_fd, &packet, XDP_DROP))
		goto out;
	set_source(&packet, &key, "192.0.2.2");
	if (expect_packet(program_fd, &packet, XDP_PASS))
		goto out;
	bucket.migration_guard = 0;
	if (bpf_map_update_elem(table_fd, &zero, &bucket, BPF_ANY))
		goto out;
	if (expect_packet(program_fd, &packet, XDP_PASS))
		goto out;
	if (bpf_map_lookup_elem(table_fd, &zero, &bucket))
		goto out;
	if (bucket.slots[0].occupied || bucket.slots[1].occupied)
		goto out;

	// The first rate drop, not an earlier allowed packet, starts protection.
	if (expect_packet(program_fd, &packet, XDP_DROP))
		goto out;

	// Promotion moves the source from the LRU map into the table
	if (!bpf_map_lookup_elem(state_fd, &key, &state))
		goto out;
	if (bpf_map_lookup_elem(table_fd, &zero, &bucket))
		goto out;
	if (!bucket.slots[0].occupied || bucket.slots[0].saddr != key.saddr)
		goto out;

	if (expect_packet(program_fd, &packet, XDP_DROP))
		goto out;
	if (bpf_map_lookup_elem(client_fd, &zero, &clients) || clients.slots[0].dropped != 2)
		goto out;

	// A protected source does not need a new validation permit after promotion.
	auth.enabled = 1;
	auth.daddr = packet.ip.daddr;
	auth.port = packet.udp.dest;
	auth.interval_ns = RL_NSEC_PER_SEC;
	bucket.migration_guard = 1;
	if (bpf_map_update_elem(auth_fd, &zero, &auth, BPF_ANY))
		goto out;
	if (bpf_map_update_elem(table_fd, &zero, &bucket, BPF_ANY))
		goto out;
	if (expect_packet(program_fd, &packet, XDP_DROP))
		goto out;
	// An unvalidated cold source is rejected before competing for the guard.
	set_source(&packet, &key, "192.0.2.7");
	if (expect_packet(program_fd, &packet, XDP_DROP))
		goto out;
	bucket.migration_guard = 0;
	if (bpf_map_update_elem(table_fd, &zero, &bucket, BPF_ANY))
		goto out;
	auth.enabled = 0;
	if (bpf_map_update_elem(auth_fd, &zero, &auth, BPF_ANY))
		goto out;

	set_source(&packet, &key, "192.0.2.3");
	for (int i = 0; i < 3; i++)
		if (expect_packet(program_fd, &packet, XDP_PASS))
			goto out;
	if (expect_packet(program_fd, &packet, XDP_DROP))
		goto out;
	set_source(&packet, &key, "192.0.2.4");
	for (int i = 0; i < 3; i++)
		if (expect_packet(program_fd, &packet, XDP_PASS))
			goto out;
	if (expect_packet(program_fd, &packet, XDP_DROP))
		goto out;
	set_source(&packet, &key, "192.0.2.5");
	if (expect_packet(program_fd, &packet, XDP_PASS))
		goto out;

	// Recovered slots can be reused without assigning debt to another source.
	if (bpf_map_lookup_elem(table_fd, &zero, &bucket))
		goto out;
	bucket.slots[0].tat = 0;
	if (bpf_map_update_elem(table_fd, &zero, &bucket, BPF_ANY))
		goto out;
	set_source(&packet, &key, "192.0.2.4");
	if (expect_packet(program_fd, &packet, XDP_DROP) ||
			bpf_map_lookup_elem(table_fd, &zero, &bucket) || bucket.slots[0].saddr != key.saddr)
		goto out;

	// Concurrent protected passes must each advance the same exact timestamp.
	config.interval_ns = 10;
	config.tolerance_ns = 9999999990ULL;
	config.rate_pps = 100000000;
	config.burst = 1000000000;
	set_source(&packet, &key, "192.0.2.6");
	initial_tat = monotonic_ns();
	if (!initial_tat)
		goto out;
	initial_tat += 5 * RL_NSEC_PER_SEC;
	bucket = (struct rl_protpen_table_bucket){};
	bucket.slots[0] = (struct rl_protpen_table_slot){
		.saddr = key.saddr,
		.occupied = 1,
		.tat = initial_tat,
	};
	if (bpf_map_update_elem(config_fd, &zero, &config, BPF_ANY) ||
			bpf_map_update_elem(table_fd, &zero, &bucket, BPF_ANY))
		goto out;
	int started = 0;
	for (int i = 0; i < 4; i++) {
		workers[i].program_fd = program_fd;
		workers[i].packet = packet;
		if (pthread_create(&threads[i], NULL, run_worker, &workers[i]))
			goto join;
		started++;
	}
join:
	for (int i = 0; i < started; i++)
		pthread_join(threads[i], NULL);
	if (started != 4)
		goto out;
	if (bpf_map_lookup_elem(table_fd, &zero, &bucket) || bucket.slots[0].tat != initial_tat + 40000)
		goto out;
	for (int i = 0; i < 4; i++)
		if (workers[i].failed)
			goto out;
	// An orphaned migration marker is harmless after its penalty recovered.
	set_source(&packet, &key, "192.0.2.8");
	state = (struct rl_entry){ .tat = RL_PROTPEN_TABLE_TAT_MARK | 1, .created_ns = 1 };
	if (bpf_map_update_elem(state_fd, &key, &state, BPF_ANY))
		goto out;
	if (expect_packet(program_fd, &packet, XDP_PASS))
		goto out;
	if (bpf_map_lookup_elem(state_fd, &key, &state) || (state.tat & RL_PROTPEN_TABLE_TAT_MARK))
		goto out;

	stats = calloc(cpus, sizeof(*stats));
	if (!stats || bpf_map_lookup_elem(stats_fd, &zero, stats))
		goto out;
	__u64 promotions = 0, full = 0, reused = 0, guard_busy = 0;
	for (int i = 0; i < cpus; i++) {
		promotions += stats[i].promotions;
		full += stats[i].promotion_full;
		reused += stats[i].reused_recovered;
		guard_busy += stats[i].guard_busy_drop;
	}
	if (promotions != 3 || full != 1 || reused != 1 || guard_busy != 1)
		goto out;
	fprintf(stdout,
			"protected penalty table: exact lookup, full bucket, recovery, validation, "
			"concurrency passed\n");
	error = 0;
out:
	free(stats);
	bpf_object__close(object);
	return error;
}
