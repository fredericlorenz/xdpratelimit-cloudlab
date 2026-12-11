// SPDX-License-Identifier: GPL-2.0
// Isolated XDP hot-path timing; no network interface is attached.
#include <arpa/inet.h>
#include <errno.h>
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ratelimit.h"

#define MAX_ROUNDS 100

struct frame {
	struct ethhdr eth;
	struct iphdr ip;
	struct udphdr udp;
	uint8_t payload[16];
} __attribute__((packed));

static int positive_int(const char *text, int *value) {
	char *end;
	long parsed;

	errno = 0;
	parsed = strtol(text, &end, 10);
	if (errno || !*text || *end || parsed < 1 || parsed > INT_MAX)
		return -1;
	*value = (int)parsed;
	return 0;
}

static int run_packet(int program_fd, const struct frame *packet, int repeat,
		      __u32 *duration) {
	LIBBPF_OPTS(bpf_test_run_opts, opts,
		.data_in = packet,
		.data_size_in = sizeof(*packet),
		.repeat = repeat);
	int error = bpf_prog_test_run_opts(program_fd, &opts);

	if (error) {
		fprintf(stderr, "XDP test run failed: %s\n", strerror(-error));
		return -1;
	}
	if (opts.retval != XDP_PASS) {
		fprintf(stderr, "expected XDP_PASS, got %u\n", opts.retval);
		return -1;
	}
	*duration = opts.duration;
	return 0;
}

int main(int argc, char **argv) {
	struct bpf_object *object;
	struct bpf_map *state_map;
	struct bpf_map *shadow_map;
	struct bpf_map *guard_map;
	struct bpf_program *program;
	struct frame packet = {};
	struct rl_config config = {
		.interval_ns = 1,
		.tolerance_ns = 9,
		.rate_pps = 1000000000,
		.burst = 10,
		.key_mode = KEY_SADDR,
		.map_mode = RL_MAP_SHARED_LOCAL,
	};
	struct rl_auth_config auth = {
		.interval_ns = RL_NSEC_PER_SEC / 100,
		.tolerance_ns = 19 * (RL_NSEC_PER_SEC / 100),
	};
	__u32 off[MAX_ROUNDS], on[MAX_ROUNDS], unused;
	const __u32 zero = 0;
	int repeat, rounds, program_fd, config_fd, auth_fd, error = 1;
	int shadow_rows = 0, shadow_columns = 0, shadow_mode;

	shadow_mode = argc == 6;
	if ((argc != 4 && argc != 6) || positive_int(argv[2], &repeat) ||
	    positive_int(argv[3], &rounds) || rounds > MAX_ROUNDS) {
		fprintf(stderr, "usage: %s BPF_OBJECT REPEAT ROUNDS (1..%d) "
			"[SHADOW_ROWS SHADOW_COLUMNS]\n",
			argv[0], MAX_ROUNDS);
		return 2;
	}
	if (shadow_mode && (positive_int(argv[4], &shadow_rows) ||
	    positive_int(argv[5], &shadow_columns) ||
	    shadow_rows > RL_SHADOW_MAX_ROWS || shadow_columns < 16 ||
	    shadow_columns > RL_SHADOW_MAX_COLUMNS ||
	    (shadow_columns & (shadow_columns - 1)))) {
		fprintf(stderr, "invalid timestamp-sketch dimensions\n");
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
	auth.daddr = packet.ip.daddr;
	auth.port = packet.udp.dest;

	object = bpf_object__open_file(argv[1], NULL);
	if (libbpf_get_error(object)) {
		fprintf(stderr, "could not open BPF object\n");
		return 1;
	}
	state_map = bpf_object__find_map_by_name(object, "rl_state");
	if (!state_map || bpf_map__set_type(state_map, BPF_MAP_TYPE_LRU_HASH)) {
		fprintf(stderr, "could not configure shared-value state map\n");
		goto out;
	}
	if (shadow_mode) {
		shadow_map = bpf_object__find_map_by_name(object, "rl_shadow");
		guard_map = bpf_object__find_map_by_name(object, "rl_shadow_guard");
		if (!shadow_map || !guard_map ||
		    bpf_map__set_max_entries(shadow_map, shadow_rows * shadow_columns) ||
		    bpf_map__set_max_entries(guard_map, shadow_columns)) {
			fprintf(stderr, "could not configure timestamp-sketch maps\n");
			goto out;
		}
		config.shadow_columns = shadow_columns;
		config.shadow_seed = 1;
	}
	if (bpf_object__load(object)) {
		fprintf(stderr, "could not load BPF object\n");
		goto out;
	}
	program = bpf_object__find_program_by_name(object, "xdp_ratelimit");
	program_fd = program ? bpf_program__fd(program) : -1;
	config_fd = bpf_object__find_map_fd_by_name(object, "rl_config");
	auth_fd = bpf_object__find_map_fd_by_name(object, "rl_auth_cfg");
	if (program_fd < 0 || config_fd < 0 || auth_fd < 0 ||
	    bpf_map_update_elem(config_fd, &zero, &config, BPF_ANY) ||
	    bpf_map_update_elem(auth_fd, &zero, &auth, BPF_ANY)) {
		fprintf(stderr, "could not configure benchmark maps\n");
		goto out;
	}
	// The first packet creates a single source entry. All timed packets use it.
	if (run_packet(program_fd, &packet, 1, &unused))
		goto out;
	for (int round = 0; round < rounds; round++) {
		for (int step = 0; step < 2; step++) {
			int enabled = (round & 1) ^ step;
			__u32 *sample = enabled ? &on[round] : &off[round];

			if (shadow_mode)
				config.shadow_rows = enabled ? shadow_rows : 0;
			else
				auth.enabled = enabled;
			if ((shadow_mode ? bpf_map_update_elem(config_fd, &zero,
						&config, BPF_ANY) :
				    bpf_map_update_elem(auth_fd, &zero, &auth, BPF_ANY)) ||
			    run_packet(program_fd, &packet, 1000, &unused) ||
			    run_packet(program_fd, &packet, repeat, sample)) {
				fprintf(stderr, "benchmark round %d failed\n", round + 1);
				goto out;
			}
		}
	}

	printf("{\"method\":\"BPF_PROG_TEST_RUN\",\"path\":\"existing-source\","
	       "\"feature\":\"%s\",\"map_mode\":\"shared-local\","
	       "\"repeat\":%d,\"rounds\":%d,\"shadow_rows\":%d,"
	       "\"shadow_columns\":%d,\"off_ns\":[",
	       shadow_mode ? "timestamp-sketch" : "sender-validation",
	       repeat, rounds, shadow_rows, shadow_columns);
	for (int round = 0; round < rounds; round++)
		printf("%s%u", round ? "," : "", off[round]);
	printf("],\"on_ns\":[");
	for (int round = 0; round < rounds; round++)
		printf("%s%u", round ? "," : "", on[round]);
	printf("]}\n");
	error = 0;

out:
	bpf_object__close(object);
	return error;
}
