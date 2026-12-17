// SPDX-License-Identifier: GPL-2.0
#include <arpa/inet.h>
#include <errno.h>
#include <getopt.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cli_internal.h"

void usage(const char *program) {
	fprintf(stderr,
			"Usage: %s --interface IFACE --profile PROFILE [OPTIONS]\n\n"
			"Options:\n"
			"  -i, --interface IFACE     Experiment interface (required unless dry-run)\n"
			"  -d, --dst IP              Victim IPv4 address (default: 10.77.0.1)\n"
			"  -s, --src IP              Target source address (default: 10.77.0.2)\n"
			"  -P, --profile NAME        Traffic profile, listed below\n"
			"  -k, --key source|flow     Map key dimension to vary (default: source)\n"
			"  -p, --proto udp|tcp       Transport protocol (default: udp)\n"
			"  -q, --target-queue QUEUE  Queue for steered traffic; attack auto-detects\n"
			"  -n, --keys COUNT          Number of disposable keys (default: 256)\n"
			"  -c, --pkts-per-key COUNT  Chaff packets per key (default: 1)\n"
			"      --packet-size BYTES   IPv4 size, up to 1500 (default: 44 UDP, 56 TCP)\n"
			"  -r, --rate PPS            0 for unthrottled, otherwise 1..1e9 pps\n"
			"  -x, --rss-file PATH       rss.conf generated from the victim\n"
			"      --sport PORT          Target source port (default: 50000)\n"
			"      --dport PORT          Destination port (default: 1234)\n"
			"      --warmup-pkts COUNT   Target packets before chaff (default: 11)\n"
			"      --retry-pkts COUNT    Target packets after chaff (default: 1)\n"
			"      --deadline-ms MS      Attack recovery deadline (default: 900)\n"
			"      --summary PATH        Write attack or timing results as JSON\n"
			"      --trial-id ID         Identity shared with fresh victim attachment\n"
			"      --chaff PROFILE       Attack chaff: steered or random (default: steered)\n"
			"      --interleave          Round-robin packets across generated flows\n"
			"      --flow-seed SEED      Reproducible flow schedule and chaff port seed\n"
			"      --dry-run             Print tuples and predicted queues only\n"
			"  -h, --help                Show this help\n\n"
			"Attack options (--profile attack):\n"
			"      --prefill-sources N   Sources on the target queue sent before the warmup\n"
			"      --prefill-pkts COUNT  Packets per prefill source (default: 1)\n"
			"      --during-pkts COUNT   Target packets spread through each chaff phase\n"
			"      --cycles COUNT        Chaff and retry cycles with fresh keys (default: 1)\n"
			"      --cycle-gap-ms MS     Pause between one cycle's retry and the next chaff\n\n"
			"Timing options (--profile timing):\n"
			"      --trials COUNT        Trials or blind candidates per pass (default: 200)\n"
			"      --timeout-ms MS       Loaded probe timeout (default: 250)\n"
			"      --anchor-timeout-ms MS\n"
			"                            Warm-up and baseline probe timeout (default: 250)\n"
			"      --interval-ms MS      Pause between trials (default: 5)\n"
			"      --burst-dport PORT    Closed port for the bursts (default: 1235)\n"
			"      --seed VALUE          Seed for trial classes and blind candidates (default: 1)\n"
			"      --paired-trials       Pair same and different trials to limit drift\n"
			"      --fresh-keys          Use disjoint burst keys in every trial\n"
			"      --blind-candidates    Measure unsteered candidates without RSS selection\n"
			"      --order-seed SEED     Shuffle fresh-key candidate order (0: index order)\n"
			"      --prefill-keys N      Blind keys sent once to fill the map before trials\n"
			"      --probe-placement P   Loaded probe placement: middle (default) or end\n"
			"      --loaded-probes K     Probes spread through each single-key burst\n"
			"      --passes N            Measure the blind candidate pool N times per run\n"
			"      --adjacent-passes     Repeat each candidate back to back across passes\n\n",
			program);
	list_profiles();
}

static int parse_u32(const char *text, uint32_t minimum, uint32_t maximum, uint32_t *value) {
	char *end = NULL;
	unsigned long parsed;

	errno = 0;
	parsed = strtoul(text, &end, 10);
	if (errno || !end || *end != '\0' || parsed < minimum || parsed > maximum)
		return -1;
	*value = (uint32_t)parsed;
	return 0;
}

static int parse_port(const char *text, uint16_t *port) {
	uint32_t parsed;

	if (parse_u32(text, 1, UINT16_MAX, &parsed) != 0)
		return -1;
	*port = (uint16_t)parsed;
	return 0;
}

static int parse_u64(const char *text, uint64_t minimum, uint64_t *value) {
	char *end = NULL;
	unsigned long long parsed;

	errno = 0;
	parsed = strtoull(text, &end, 10);
	if (errno || !end || *end != '\0' || *text == '-' || parsed < minimum)
		return -1;
	*value = (uint64_t)parsed;
	return 0;
}

// Parses one option of the timing profile. Returns -1 for an invalid value or an unknown option.
static int parse_timing_option(int option, const char *arg, struct timing_options *timing) {
	switch (option) {
	case 1010:
		return parse_u32(arg, 2, 1000000, &timing->trials);
	case 1011:
		return parse_u32(arg, 1, 60000, &timing->timeout_ms);
	case 1012:
		return parse_u32(arg, 1, 60000, &timing->anchor_timeout_ms);
	case 1013:
		return parse_u32(arg, 0, 60000, &timing->interval_ms);
	case 1014:
		return parse_port(arg, &timing->burst_dport);
	case 1015:
		return parse_u64(arg, 1, &timing->seed);
	case 1016:
		timing->paired_trials = 1;
		return 0;
	case 1017:
		timing->fresh_keys = 1;
		return 0;
	case 1018:
		timing->blind_candidates = 1;
		return 0;
	case 1019:
		return parse_u64(arg, 0, &timing->order_seed);
	case 1020:
		return parse_u32(arg, 0, UINT16_MAX - 1, &timing->prefill_keys);
	case 1021:
		if (strcmp(arg, "middle") == 0)
			timing->probe_at_end = 0;
		else if (strcmp(arg, "end") == 0)
			timing->probe_at_end = 1;
		else
			return -1;
		return 0;
	case 1022:
		return parse_u32(arg, 1, TG_MAX_TIMING_PROBES, &timing->loaded_probes);
	case 1023:
		return parse_u32(arg, 1, 100, &timing->passes);
	case 1024:
		timing->adjacent_passes = 1;
		return 0;
	default:
		return -1;
	}
}

int parse_ipv4(const char *text, uint32_t *address_be) {
	struct in_addr address;

	if (inet_pton(AF_INET, text, &address) != 1)
		return -1;
	*address_be = address.s_addr;
	return 0;
}

int parse_options(int argc, char **argv, struct tg_options *opts) {
	static const struct option long_options[] = {
		{ "interface", required_argument, NULL, 'i' },
		{ "dst", required_argument, NULL, 'd' },
		{ "src", required_argument, NULL, 's' },
		{ "profile", required_argument, NULL, 'P' },
		{ "key", required_argument, NULL, 'k' },
		{ "proto", required_argument, NULL, 'p' },
		{ "target-queue", required_argument, NULL, 'q' },
		{ "keys", required_argument, NULL, 'n' },
		{ "pkts-per-key", required_argument, NULL, 'c' },
		{ "rate", required_argument, NULL, 'r' },
		{ "rss-file", required_argument, NULL, 'x' },
		{ "sport", required_argument, NULL, 1000 },
		{ "dport", required_argument, NULL, 1001 },
		{ "warmup-pkts", required_argument, NULL, 1002 },
		{ "retry-pkts", required_argument, NULL, 1003 },
		{ "deadline-ms", required_argument, NULL, 1004 },
		{ "summary", required_argument, NULL, 1005 },
		{ "dry-run", no_argument, NULL, 1006 },
		{ "trial-id", required_argument, NULL, 1007 },
		{ "chaff", required_argument, NULL, 1008 },
		{ "packet-size", required_argument, NULL, 1009 },
		{ "trials", required_argument, NULL, 1010 },
		{ "timeout-ms", required_argument, NULL, 1011 },
		{ "anchor-timeout-ms", required_argument, NULL, 1012 },
		{ "interval-ms", required_argument, NULL, 1013 },
		{ "burst-dport", required_argument, NULL, 1014 },
		{ "seed", required_argument, NULL, 1015 },
		{ "paired-trials", no_argument, NULL, 1016 },
		{ "fresh-keys", no_argument, NULL, 1017 },
		{ "blind-candidates", no_argument, NULL, 1018 },
		{ "order-seed", required_argument, NULL, 1019 },
		{ "prefill-keys", required_argument, NULL, 1020 },
		{ "probe-placement", required_argument, NULL, 1021 },
		{ "loaded-probes", required_argument, NULL, 1022 },
		{ "passes", required_argument, NULL, 1023 },
		{ "adjacent-passes", no_argument, NULL, 1024 },
		{ "interleave", no_argument, NULL, 1025 },
		{ "flow-seed", required_argument, NULL, 1026 },
		{ "prefill-sources", required_argument, NULL, 1027 },
		{ "prefill-pkts", required_argument, NULL, 1028 },
		{ "during-pkts", required_argument, NULL, 1029 },
		{ "cycles", required_argument, NULL, 1030 },
		{ "cycle-gap-ms", required_argument, NULL, 1031 },
		{ "help", no_argument, NULL, 'h' },
		{},
	};
	static const char short_options[] = "i:d:s:P:k:p:q:n:c:r:x:h";
	int option;

	while ((option = getopt_long(argc, argv, short_options, long_options, NULL)) != -1) {
		switch (option) {
		case 'i':
			opts->ifname = optarg;
			break;
		case 'd':
			if (parse_ipv4(optarg, &opts->dst_ip_be) != 0)
				return -1;
			break;
		case 's':
			if (parse_ipv4(optarg, &opts->src_ip_be) != 0)
				return -1;
			break;
		case 'P':
			opts->profile_name = optarg;
			break;
		case 'k':
			if (strcmp(optarg, "source") == 0)
				opts->key_mode = TG_KEY_SOURCE;
			else if (strcmp(optarg, "flow") == 0)
				opts->key_mode = TG_KEY_FLOW;
			else
				return -1;
			break;
		case 'p':
			if (strcmp(optarg, "udp") == 0)
				opts->proto = TG_PROTO_UDP;
			else if (strcmp(optarg, "tcp") == 0)
				opts->proto = TG_PROTO_TCP;
			else
				return -1;
			break;
		case 'q': {
			uint32_t queue;

			if (parse_u32(optarg, 0, INT_MAX, &queue) != 0)
				return -1;
			opts->target_queue = (int)queue;
			break;
		}
		case 'n':
			if (parse_u32(optarg, 1, UINT32_MAX, &opts->num_keys) != 0)
				return -1;
			break;
		case 'c':
			if (parse_u32(optarg, 1, UINT32_MAX, &opts->pkts_per_key) != 0)
				return -1;
			break;
		case 'r':
			if (parse_u32(optarg, 0, 1000000000U, &opts->rate_pps) != 0)
				return -1;
			break;
		case 'x':
			opts->rss_file = optarg;
			break;
		case 1000:
			if (parse_port(optarg, &opts->base_sport) != 0)
				return -1;
			break;
		case 1001:
			if (parse_port(optarg, &opts->base_dport) != 0)
				return -1;
			break;
		case 1002:
			if (parse_u32(optarg, 1, UINT32_MAX, &opts->warmup_pkts) != 0)
				return -1;
			break;
		case 1003:
			if (parse_u32(optarg, 1, UINT32_MAX, &opts->retry_pkts) != 0)
				return -1;
			break;
		case 1004:
			if (parse_u32(optarg, 1, UINT32_MAX, &opts->deadline_ms) != 0)
				return -1;
			break;
		case 1005:
			opts->summary_file = optarg;
			break;
		case 1006:
			opts->dry_run = 1;
			break;
		case 1007:
			if (parse_u64(optarg, 1, &opts->trial_id) != 0)
				return -1;
			break;
		case 1008:
			if (strcmp(optarg, "steered") != 0 && strcmp(optarg, "random") != 0)
				return -1;
			opts->chaff_profile = optarg;
			break;
		case 1009:
			if (parse_u32(optarg, TG_MIN_UDP_PACKET_LEN, MAX_PACKET_LEN, &opts->packet_size) != 0)
				return -1;
			break;
		case 1025:
			opts->interleave = 1;
			break;
		case 1026:
			if (parse_u32(optarg, 0, UINT32_MAX, &opts->flow_seed) != 0)
				return -1;
			break;
		case 1027:
			if (parse_u32(optarg, 0, UINT16_MAX - 1, &opts->prefill_sources) != 0)
				return -1;
			break;
		case 1028:
			if (parse_u32(optarg, 1, UINT32_MAX, &opts->prefill_pkts) != 0)
				return -1;
			break;
		case 1029:
			if (parse_u32(optarg, 0, UINT32_MAX, &opts->during_pkts) != 0)
				return -1;
			break;
		case 1030:
			if (parse_u32(optarg, 1, UINT32_MAX, &opts->cycles) != 0)
				return -1;
			break;
		case 1031:
			if (parse_u32(optarg, 0, 3600000, &opts->cycle_gap_ms) != 0)
				return -1;
			break;
		case 'h':
			usage(argv[0]);
			exit(EXIT_SUCCESS);
		default:
			if (parse_timing_option(option, optarg, &opts->timing) != 0)
				return -1;
			break;
		}
	}
	if (optind != argc || (!opts->dry_run && !opts->ifname))
		return -1;
	if (opts->key_mode == TG_KEY_SOURCE && opts->num_keys > MAX_SOURCE_KEYS)
		return -1;
	return 0;
}
