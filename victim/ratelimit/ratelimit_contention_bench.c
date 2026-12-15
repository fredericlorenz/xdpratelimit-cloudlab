// SPDX-License-Identifier: GPL-2.0
// Concurrent kernel test runs against one XDP program and its shared maps.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "ratelimit.h"

#define MAX_THREADS 32
#define MAX_ROUNDS 20

struct frame {
	struct ethhdr eth;
	struct iphdr ip;
	struct udphdr udp;
	uint8_t payload[16];
} __attribute__((packed));

struct worker {
	struct frame packet;
	atomic_int *ready, *go;
	int cpu, program_fd, repeat, error;
};

struct counts {
	uint64_t rx, passed, dropped, busy, contention, rate, fail;
};

static int parse_int(const char *text, int min, int max) {
	char *end;
	long value = strtol(text, &end, 10);
	return *text && !*end && value >= min && value <= max ? (int)value : -1;
}

static int usage(const char *program) {
	fprintf(stderr, "usage: %s BPF_OBJECT THREADS REPEAT ROUNDS ROWS COLUMNS shared|separate\n",
			program);
	return 2;
}

static uint64_t nanoseconds(void) {
	struct timespec now;
	clock_gettime(CLOCK_MONOTONIC, &now);
	return (uint64_t)now.tv_sec * RL_NSEC_PER_SEC + now.tv_nsec;
}

static int read_counts(int fd, struct counts *out) {
	int ncpu = libbpf_num_possible_cpus();
	size_t stride = (sizeof(struct rl_stats) + 7) & ~(size_t)7;
	char *values;
	__u32 zero = 0;

	if (ncpu <= 0 || !(values = calloc(ncpu, stride)))
		return -1;
	if (bpf_map_lookup_elem(fd, &zero, values)) {
		free(values);
		return -1;
	}

	*out = (struct counts){};
	for (int cpu = 0; cpu < ncpu; cpu++) {
		struct rl_stats *s = (void *)(values + cpu * stride);
		out->rx += s->rx;
		out->passed += s->passed;
		out->dropped += s->dropped;
		out->busy += s->sketch_busy_drop;
		out->contention += s->contention_drop;
		out->rate += s->sketch_rate_drop;
		out->fail += s->sketch_fail_drop;
	}

	free(values);
	return 0;
}

static void *run_worker(void *arg) {
	struct worker *w = arg;
	cpu_set_t set;
	LIBBPF_OPTS(bpf_test_run_opts, opts, .data_in = &w->packet, .data_size_in = sizeof(w->packet),
			.repeat = 1);

	CPU_ZERO(&set);
	CPU_SET(w->cpu, &set);
	w->error = pthread_setaffinity_np(pthread_self(), sizeof(set), &set);
	atomic_fetch_add(w->ready, 1);
	while (!atomic_load(w->go))
		sched_yield();
	for (int i = 0; i < w->repeat && !w->error; i++)
		w->error = bpf_prog_test_run_opts(w->program_fd, &opts);
	return NULL;
}

static int run_batch(int program_fd, int stats_fd, const struct frame *packet, const int *cpus,
		int threads, int repeat, int separate, struct counts *delta, uint64_t *wall_ns) {
	pthread_t tids[MAX_THREADS];
	struct worker workers[MAX_THREADS] = {};
	struct counts before, after;
	atomic_int ready = 0, go = 0;
	int started = 0, error = 0;
	uint64_t start;

	if (read_counts(stats_fd, &before))
		return -1;

	for (int i = 0; i < threads; i++) {
		workers[i] = (struct worker){ .packet = *packet,
			.ready = &ready,
			.go = &go,
			.cpu = cpus[i],
			.program_fd = program_fd,
			.repeat = repeat };
		if (separate)
			workers[i].packet.ip.saddr = htonl(0xc0000202U + i);
		if (pthread_create(&tids[i], NULL, run_worker, &workers[i])) {
			error = -1;
			break;
		}
		started++;
	}

	while (atomic_load(&ready) != started)
		sched_yield();
	start = nanoseconds();
	atomic_store(&go, 1);
	for (int i = 0; i < started; i++) {
		pthread_join(tids[i], NULL);
		if (workers[i].error)
			error = -1;
	}

	*wall_ns = nanoseconds() - start;
	if (error || read_counts(stats_fd, &after))
		return -1;
	*delta = (struct counts){ after.rx - before.rx, after.passed - before.passed,
		after.dropped - before.dropped, after.busy - before.busy,
		after.contention - before.contention, after.rate - before.rate, after.fail - before.fail };
	return 0;
}

int main(int argc, char **argv) {
	struct bpf_object *object;
	struct bpf_map *state, *sketch, *guard;
	struct bpf_program *program;
	struct frame packet = {};
	struct rl_config config = { .interval_ns = 1,
		.tolerance_ns = 9,
		.rate_pps = 1000000000,
		.burst = 10,
		.key_mode = KEY_SADDR,
		.map_mode = RL_MAP_SHARED_LOCAL,
		.sketch_seed = 1 };
	cpu_set_t allowed;
	int cpus[MAX_THREADS], available = 0, threads, repeat, rounds, rows, columns;
	int separate, program_fd, stats_fd, config_fd, error = 1;
	__u32 zero = 0;
	int first = 1;

	if (argc != 8)
		return usage(argv[0]);
	threads = parse_int(argv[2], 1, MAX_THREADS);
	repeat = parse_int(argv[3], 1, 1000000);
	rounds = parse_int(argv[4], 1, MAX_ROUNDS);
	rows = parse_int(argv[5], 1, RL_SKETCH_MAX_ROWS);
	columns = parse_int(argv[6], 16, RL_SKETCH_MAX_COLUMNS);
	separate = !strcmp(argv[7], "separate");
	if (threads < 0 || repeat < 0 || rounds < 0 || rows < 0 || columns < 0)
		return usage(argv[0]);
	if (columns & (columns - 1))
		return usage(argv[0]);
	if (!separate && strcmp(argv[7], "shared"))
		return usage(argv[0]);

	if (sched_getaffinity(0, sizeof(allowed), &allowed))
		return 1;
	for (int cpu = 0; cpu < CPU_SETSIZE && available < threads; cpu++)
		if (CPU_ISSET(cpu, &allowed))
			cpus[available++] = cpu;
	if (available < threads) {
		fprintf(stderr, "fewer allowed CPUs than requested threads\n");
		return 2;
	}

	packet.eth.h_proto = htons(ETH_P_IP);
	packet.ip.version = 4;
	packet.ip.ihl = 5;
	packet.ip.tot_len = htons(sizeof(packet) - sizeof(packet.eth));
	packet.ip.protocol = IPPROTO_UDP;
	packet.ip.saddr = htonl(0xc0000202U);
	packet.ip.daddr = htonl(0xc0000201U);
	packet.udp.source = htons(50000);
	packet.udp.dest = htons(1234);
	packet.udp.len = htons(sizeof(packet.udp) + sizeof(packet.payload));

	object = bpf_object__open_file(argv[1], NULL);
	if (libbpf_get_error(object))
		return 1;

	state = bpf_object__find_map_by_name(object, "rl_state");
	sketch = bpf_object__find_map_by_name(object, "rl_sketch_tat");
	guard = bpf_object__find_map_by_name(object, "rl_sketch_guard");
	if (!state || !sketch || !guard)
		goto out;
	if (bpf_map__set_type(state, BPF_MAP_TYPE_LRU_HASH))
		goto out;
	if (bpf_map__set_max_entries(sketch, rows * columns) ||
			bpf_map__set_max_entries(guard, columns))
		goto out;

	if (bpf_object__load(object))
		goto out;

	program = bpf_object__find_program_by_name(object, "xdp_ratelimit");
	program_fd = program ? bpf_program__fd(program) : -1;
	stats_fd = bpf_object__find_map_fd_by_name(object, "rl_stats");
	config_fd = bpf_object__find_map_fd_by_name(object, "rl_config");
	config.sketch_columns = columns;
	if (program_fd < 0 || stats_fd < 0 || config_fd < 0)
		goto out;
	if (bpf_map_update_elem(config_fd, &zero, &config, BPF_ANY))
		goto out;

	// Give every source a main-map entry before timing existing-source traffic.
	for (int i = 0; i < (separate ? threads : 1); i++) {
		LIBBPF_OPTS(bpf_test_run_opts, opts, .data_in = &packet, .data_size_in = sizeof(packet));
		packet.ip.saddr = htonl(0xc0000202U + i);
		if (bpf_prog_test_run_opts(program_fd, &opts) || opts.retval != XDP_PASS)
			goto out;
	}

	packet.ip.saddr = htonl(0xc0000202U);
	fprintf(stdout,
			"{\"method\":\"BPF_PROG_TEST_RUN\",\"path\":\"concurrent-existing-source\","
			"\"feature\":\"penalty-sketch\",\"threads\":%d,\"repeat\":%d,\"rounds\":%d,"
			"\"sketch_rows\":%d,\"sketch_columns\":%d,\"source_mode\":\"%s\",\"samples\":[",
			threads, repeat, rounds, rows, columns, argv[7]);

	for (int round = 0; round < rounds; round++) {
		for (int step = 0; step < 2; step++) {
			struct counts counts;
			uint64_t wall;
			int enabled = (round & 1) ^ step;
			config.sketch_rows = enabled ? rows : 0;

			if (bpf_map_update_elem(config_fd, &zero, &config, BPF_ANY))
				goto out;
			if (run_batch(program_fd, stats_fd, &packet, cpus, threads, repeat, separate, &counts,
						&wall))
				goto out;

			fprintf(stdout,
					"%s{\"enabled\":%s,\"rx\":%llu,\"passed\":%llu,\"dropped\":%llu,\"busy\":%llu,"
					"\"contention\":%llu,\"rate\":%llu,\"fail\":%llu,\"wall_ns\":%llu}",
					first ? "" : ",", enabled ? "true" : "false", (unsigned long long)counts.rx,
					(unsigned long long)counts.passed, (unsigned long long)counts.dropped,
					(unsigned long long)counts.busy, (unsigned long long)counts.contention,
					(unsigned long long)counts.rate, (unsigned long long)counts.fail,
					(unsigned long long)wall);
			first = 0;
		}
	}

	puts("]}");
	error = 0;

out:
	bpf_object__close(object);
	return error;
}
