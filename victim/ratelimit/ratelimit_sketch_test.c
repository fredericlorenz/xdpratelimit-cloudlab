// SPDX-License-Identifier: GPL-2.0
// Kernel test-run checks for sketch enforcement without a network interface.
#include <arpa/inet.h>
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>

#include "ratelimit.h"

struct frame {
	struct ethhdr eth;
	struct iphdr ip;
	struct udphdr udp;
	uint8_t payload[16];
} __attribute__((packed));

static int expect_packet(int program_fd, const struct frame *packet, __u32 expected) {
	LIBBPF_OPTS(bpf_test_run_opts, opts, .data_in = packet, .data_size_in = sizeof(*packet));

	if (bpf_prog_test_run_opts(program_fd, &opts) || opts.retval != expected) {
		fprintf(stderr, "test run: expected verdict %u, got %u\n", expected, opts.retval);
		return -1;
	}
	return 0;
}

int main(int argc, char **argv) {
	struct bpf_object *object;
	struct bpf_map *state_map, *sketch_map, *guard_map;
	struct bpf_program *program;
	struct frame packet = {};
	struct rl_key key = {};
	struct rl_entry entry;
	struct rl_config config = {
		.interval_ns = RL_NSEC_PER_SEC,
		.tolerance_ns = 9 * RL_NSEC_PER_SEC,
		.rate_pps = 1,
		.burst = 10,
		.key_mode = KEY_SADDR,
		.map_mode = RL_MAP_SHARED_LOCAL,
		.sketch_rows = 3,
		.sketch_columns = 16,
		.sketch_seed = 1,
	};
	struct timespec clock;
	__u64 value, inflated;
	__u32 column[3], zero = 0, one = 1;
	int program_fd, state_fd, sketch_fd, guard_fd, config_fd, error = 1;

	if (argc != 2) {
		fprintf(stderr, "usage: %s BPF_OBJECT\n", argv[0]);
		return 2;
	}

	packet.eth.h_proto = htons(ETH_P_IP);
	packet.ip.version = 4;
	packet.ip.ihl = 5;
	packet.ip.tot_len = htons(sizeof(packet) - sizeof(packet.eth));
	packet.ip.protocol = IPPROTO_UDP;
	packet.ip.saddr = inet_addr("192.0.2.2");
	packet.ip.daddr = inet_addr("192.0.2.1");
	packet.udp.source = htons(50000);
	packet.udp.dest = htons(1234);
	packet.udp.len = htons(sizeof(packet.udp) + sizeof(packet.payload));
	key.saddr = packet.ip.saddr;

	object = bpf_object__open_file(argv[1], NULL);
	if (libbpf_get_error(object)) {
		fprintf(stderr, "could not open BPF object\n");
		return 1;
	}

	state_map = bpf_object__find_map_by_name(object, "rl_state");
	sketch_map = bpf_object__find_map_by_name(object, "rl_sketch_tat");
	guard_map = bpf_object__find_map_by_name(object, "rl_sketch_guard");
	if (!state_map || !sketch_map || !guard_map) {
		fprintf(stderr, "could not find test maps\n");
		goto out;
	}
	if (bpf_map__set_type(state_map, BPF_MAP_TYPE_LRU_HASH) ||
			bpf_map__set_max_entries(sketch_map, 3 * 16) ||
			bpf_map__set_max_entries(guard_map, 16)) {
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
	sketch_fd = bpf_map__fd(sketch_map);
	guard_fd = bpf_map__fd(guard_map);
	config_fd = bpf_object__find_map_fd_by_name(object, "rl_config");

	if (program_fd < 0 || state_fd < 0 || sketch_fd < 0 || guard_fd < 0 || config_fd < 0)
		goto out;
	if (bpf_map_update_elem(config_fd, &zero, &config, BPF_ANY))
		goto out;
	if (expect_packet(program_fd, &packet, XDP_PASS))
		goto out;

	for (__u32 row = 0; row < 3; row++) {
		for (column[row] = row * 16; column[row] < (row + 1) * 16; column[row]++) {
			if (bpf_map_lookup_elem(sketch_fd, &column[row], &value))
				goto out;
			if (value)
				break;
		}
		if (column[row] == (row + 1) * 16)
			goto out;
	}

	// An overlapping packet drops even when its main entry already exists.
	if (bpf_map_update_elem(guard_fd, &column[0], &one, BPF_ANY))
		goto out;
	if (expect_packet(program_fd, &packet, XDP_DROP))
		goto out;
	if (bpf_map_update_elem(guard_fd, &column[0], &zero, BPF_ANY))
		goto out;

	if (clock_gettime(CLOCK_MONOTONIC, &clock))
		goto out;
	inflated = (__u64)clock.tv_sec * RL_NSEC_PER_SEC + clock.tv_nsec + 20 * RL_NSEC_PER_SEC;

	// An LRU miss uses the lower rows even when one cell contains unrelated debt.
	if (bpf_map_update_elem(sketch_fd, &column[0], &inflated, BPF_ANY))
		goto out;
	if (bpf_map_delete_elem(state_fd, &key))
		goto out;
	if (expect_packet(program_fd, &packet, XDP_PASS))
		goto out;

	// Replace the inflated first-row cell with the second row's value
	if (bpf_map_lookup_elem(sketch_fd, &column[1], &value))
		goto out;
	if (bpf_map_update_elem(sketch_fd, &column[0], &value, BPF_ANY))
		goto out;

	// An existing entry uses its exact debt even when every sketch row is high.
	for (__u32 row = 0; row < 3; row++) {
		if (bpf_map_update_elem(sketch_fd, &column[row], &inflated, BPF_ANY))
			goto out;
	}
	if (expect_packet(program_fd, &packet, XDP_PASS) || bpf_map_lookup_elem(state_fd, &key, &entry))
		goto out;
	for (__u32 row = 0; row < 3; row++)
		if (bpf_map_update_elem(sketch_fd, &column[row], &entry.tat, BPF_ANY))
			goto out;

	// After the normal burst is spent, deleting the LRU key cannot reset debt.
	for (int i = 3; i < 10; i++)
		if (expect_packet(program_fd, &packet, XDP_PASS))
			goto out;
	if (expect_packet(program_fd, &packet, XDP_DROP) || bpf_map_delete_elem(state_fd, &key) ||
			expect_packet(program_fd, &packet, XDP_DROP))
		goto out;

	puts("penalty sketch: overlap, row isolation, exact hit, lost-state debt passed");
	error = 0;

out:
	bpf_object__close(object);
	return error;
}
