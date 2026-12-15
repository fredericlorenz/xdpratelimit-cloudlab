// SPDX-License-Identifier: GPL-2.0
#define _GNU_SOURCE
#include "wan_burst_client.h"

#include <arpa/inet.h>
#include <getopt.h>
#include <inttypes.h>
#include <net/if.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#define PATH_BYTES 4096

volatile sig_atomic_t stop_requested;

static void request_stop(int signal_number) {
	(void)signal_number;
	stop_requested = 1;
}

static void usage(const char *program) {
	fprintf(stderr,
			"Usage: %s --server HOST --output PREFIX [options]\n"
			"  --server HOST          echo server (IPv4 address or name)\n"
			"  --echo-port PORT       echo port (default 41234)\n"
			"  --chaff-port PORT      logging-only chaff port (default 41235)\n"
			"  --trials N             maximum trials (default 20000)\n"
			"  --duration-s S         stop after S seconds (default: no limit)\n"
			"  --interval-us US       minimum time between trial starts (default 5000)\n"
			"  --chaff N              chaff packets per trial (default 16)\n"
			"  --chaff-gap-ns NS      spacing of chaff packets, 0 = back to back\n"
			"                         (default 10000, i.e. 100 kpps)\n"
			"  --no-waited-baseline   omit the awaited baseline probe\n"
			"  --waited-timeout-ms MS wait for the awaited baseline (default 1000)\n"
			"  --drain-ms MS          wait for late replies at the end (default 2000)\n"
			"  --payload-bytes N      UDP payload size, 32..1400 (default 32)\n"
			"  --bind ADDRESS         local IPv4 address\n"
			"  --interface NAME       send through this interface (macOS IP_BOUND_IF,\n"
			"                         Linux SO_BINDTODEVICE, needs privileges)\n"
			"  --label TEXT           label stored in the metadata ([A-Za-z0-9._-])\n"
			"  --output PREFIX        writes PREFIX.csv and PREFIX.json\n"
			"  --overwrite            replace existing output files\n",
			program);
}

// Labels go into the JSON metadata unescaped, so they are limited to safe characters
static int check_label(const char *label) {
	if (!*label || strlen(label) > 64)
		return -1;

	for (const char *c = label; *c; c++) {
		if (!((*c >= 'a' && *c <= 'z') || (*c >= 'A' && *c <= 'Z') || (*c >= '0' && *c <= '9') ||
					*c == '.' || *c == '_' || *c == '-'))
			return -1;
	}
	return 0;
}

static int parse_option(int option, const char *arg, struct client_options *opts) {
	switch (option) {
	case 's':
		opts->server = arg;
		return 0;
	case 'e':
		return wan_parse_u32(arg, 1, 65535, &opts->echo_port);
	case 'c':
		return wan_parse_u32(arg, 1, 65535, &opts->chaff_port);
	case 'n':
		return wan_parse_u32(arg, 1, 5000000, &opts->trials);
	case 'd':
		return wan_parse_u32(arg, 1, 86400, &opts->duration_s);
	case 'i':
		return wan_parse_u32(arg, 100, 10000000, &opts->interval_us);
	case 'k':
		return wan_parse_u32(arg, 0, 1024, &opts->chaff);
	case 'g':
		return wan_parse_u32(arg, 0, 10000000, &opts->chaff_gap_ns);
	case 'W':
		opts->waited_baseline = 0;
		return 0;
	case 't':
		return wan_parse_u32(arg, 1, 60000, &opts->waited_timeout_ms);
	case 'D':
		return wan_parse_u32(arg, 0, 60000, &opts->drain_ms);
	case 'p':
		return wan_parse_u32(arg, WAN_HEADER_BYTES, WAN_MAX_PAYLOAD_BYTES, &opts->payload_bytes);
	case 'b':
		opts->bind_address = arg;
		return 0;
	case 'I':
		opts->interface = arg;
		return 0;
	case 'l':
		opts->label = arg;
		return check_label(arg);
	case 'o':
		opts->output = arg;
		return 0;
	case 'O':
		opts->overwrite = 1;
		return 0;
	default:
		return -1;
	}
}

static int parse_options(int argc, char **argv, struct client_options *opts) {
	static const struct option options[] = {
		{ "server", required_argument, NULL, 's' },
		{ "echo-port", required_argument, NULL, 'e' },
		{ "chaff-port", required_argument, NULL, 'c' },
		{ "trials", required_argument, NULL, 'n' },
		{ "duration-s", required_argument, NULL, 'd' },
		{ "interval-us", required_argument, NULL, 'i' },
		{ "chaff", required_argument, NULL, 'k' },
		{ "chaff-gap-ns", required_argument, NULL, 'g' },
		{ "no-waited-baseline", no_argument, NULL, 'W' },
		{ "waited-timeout-ms", required_argument, NULL, 't' },
		{ "drain-ms", required_argument, NULL, 'D' },
		{ "payload-bytes", required_argument, NULL, 'p' },
		{ "bind", required_argument, NULL, 'b' },
		{ "interface", required_argument, NULL, 'I' },
		{ "label", required_argument, NULL, 'l' },
		{ "output", required_argument, NULL, 'o' },
		{ "overwrite", no_argument, NULL, 'O' },
		{ "help", no_argument, NULL, 'h' },
		{ NULL, 0, NULL, 0 },
	};
	int option;
	int option_index = 0;

	*opts = (struct client_options){
		.echo_port = 41234,
		.chaff_port = 41235,
		.trials = 20000,
		.interval_us = 5000,
		.chaff = 16,
		.chaff_gap_ns = 10000,
		.waited_baseline = 1,
		.waited_timeout_ms = 1000,
		.drain_ms = 2000,
		.payload_bytes = WAN_HEADER_BYTES,
		.label = "wan-burst",
	};

	while ((option = getopt_long(argc, argv, "", options, &option_index)) != -1) {
		if (option == 'h') {
			usage(argv[0]);
			exit(EXIT_SUCCESS);
		}
		if (option == '?')
			return -1;
		if (parse_option(option, optarg, opts) != 0) {
			fprintf(stderr, "invalid value for --%s: %s\n", options[option_index].name,
					optarg ? optarg : "");
			return -1;
		}
	}

	if (optind != argc || !opts->server || !opts->output) {
		fprintf(stderr, "--server and --output are required\n");
		return -1;
	}
	if (opts->echo_port == opts->chaff_port) {
		fprintf(stderr, "echo and chaff ports must differ\n");
		return -1;
	}
	return 0;
}

// Builds PREFIX.SUFFIX and refuses to replace an existing file unless --overwrite is given
static int output_path(const struct client_options *opts, const char *suffix, char *path) {
	struct stat info;
	int length = snprintf(path, PATH_BYTES, "%s%s", opts->output, suffix);

	if (length < 0 || length >= PATH_BYTES) {
		fprintf(stderr, "output prefix is too long\n");
		return -1;
	}
	if (!opts->overwrite && stat(path, &info) == 0) {
		fprintf(stderr, "output already exists: %s (use --overwrite)\n", path);
		return -1;
	}
	return 0;
}

static int resolve_server(const char *host, struct sockaddr_in *server) {
	struct addrinfo hints = { .ai_family = AF_INET, .ai_socktype = SOCK_DGRAM };
	struct addrinfo *result = NULL;
	int status = getaddrinfo(host, NULL, &hints, &result);

	if (status != 0 || !result) {
		fprintf(stderr, "cannot resolve %s: %s\n", host, gai_strerror(status));
		return -1;
	}

	memcpy(server, result->ai_addr, sizeof(*server));
	freeaddrinfo(result);
	return 0;
}

static int bind_interface(int sock, const char *name) {
#if defined(IP_BOUND_IF)
	unsigned int index = if_nametoindex(name);

	if (!index) {
		fprintf(stderr, "unknown interface %s\n", name);
		return -1;
	}
	if (setsockopt(sock, IPPROTO_IP, IP_BOUND_IF, &index, sizeof(index)) != 0) {
		perror("setsockopt IP_BOUND_IF");
		return -1;
	}
	return 0;
#elif defined(SO_BINDTODEVICE)
	if (setsockopt(sock, SOL_SOCKET, SO_BINDTODEVICE, name, (socklen_t)strlen(name)) != 0) {
		perror("setsockopt SO_BINDTODEVICE");
		return -1;
	}
	return 0;
#else
	(void)sock;
	(void)name;
	fprintf(stderr, "--interface is not supported on this system\n");
	return -1;
#endif
}

static int bind_address(int sock, const char *text) {
	struct sockaddr_in address = { .sin_family = AF_INET };

	if (inet_pton(AF_INET, text, &address.sin_addr) != 1) {
		fprintf(stderr, "invalid --bind address\n");
		return -1;
	}
	if (bind(sock, (struct sockaddr *)&address, sizeof(address)) != 0) {
		perror("bind");
		return -1;
	}
	return 0;
}

// Opens a UDP socket connected to the given server port
static int open_socket(const struct client *client, uint32_t port) {
	const struct client_options *opts = &client->opts;
	struct sockaddr_in destination = client->server;
	int buffer_bytes = 4 << 20;
	int sock = socket(AF_INET, SOCK_DGRAM, 0);

	if (sock < 0) {
		perror("socket");
		return -1;
	}

	// Larger buffers only reduce drops during bursts, so a failure is not fatal
	setsockopt(sock, SOL_SOCKET, SO_RCVBUF, &buffer_bytes, sizeof(buffer_bytes));
	setsockopt(sock, SOL_SOCKET, SO_SNDBUF, &buffer_bytes, sizeof(buffer_bytes));

	if (opts->interface && bind_interface(sock, opts->interface) != 0)
		goto fail;
	if (opts->bind_address && bind_address(sock, opts->bind_address) != 0)
		goto fail;

	destination.sin_port = htons((uint16_t)port);
	if (connect(sock, (struct sockaddr *)&destination, sizeof(destination)) != 0) {
		perror("connect");
		goto fail;
	}
	return sock;

fail:
	close(sock);
	return -1;
}

// Opens the probe socket with kernel receive timestamps and records its local address
static int open_probe_socket(struct client *client) {
	socklen_t length = sizeof(client->local);

	client->probe_sock = open_socket(client, client->opts.echo_port);
	if (client->probe_sock < 0)
		return -1;

	if (wan_enable_rx_timestamps(client->probe_sock) != 0) {
		perror("enable kernel receive timestamps");
		return -1;
	}
	if (getsockname(client->probe_sock, (struct sockaddr *)&client->local, &length) != 0) {
		perror("getsockname");
		return -1;
	}
	return 0;
}

// Tags every packet of this run, so replies from earlier runs are counted as stray
static uint32_t random_run_id(void) {
	uint32_t value = 0;
	FILE *source = fopen("/dev/urandom", "rb");

	if (!source || fread(&value, sizeof(value), 1, source) != 1)
		value = (uint32_t)(wan_realtime_ns() ^ ((uint64_t)getpid() << 16));
	if (source)
		fclose(source);
	return value ? value : 1;
}

static int open_client(struct client *client) {
	struct sigaction action = { .sa_handler = request_stop };

	if (resolve_server(client->opts.server, &client->server) != 0)
		return -1;

	client->trials = calloc(client->opts.trials, sizeof(*client->trials));
	if (!client->trials) {
		perror("allocate trial records");
		return -1;
	}

	if (open_probe_socket(client) != 0)
		return -1;
	client->chaff_sock = open_socket(client, client->opts.chaff_port);
	if (client->chaff_sock < 0)
		return -1;
	client->run_id = random_run_id();

	sigemptyset(&action.sa_mask);
	sigaction(SIGINT, &action, NULL);
	sigaction(SIGTERM, &action, NULL);
	return 0;
}

static void close_client(struct client *client) {
	if (client->probe_sock >= 0)
		close(client->probe_sock);
	if (client->chaff_sock >= 0)
		close(client->chaff_sock);
	free(client->trials);
}

int main(int argc, char **argv) {
	struct client client = { .probe_sock = -1, .chaff_sock = -1 };
	char csv_path[PATH_BYTES];
	char json_path[PATH_BYTES];
	uint64_t started_ns;
	uint64_t finished_ns;
	const char *run_status;
	int status = EXIT_FAILURE;

	if (parse_options(argc, argv, &client.opts) != 0) {
		usage(argv[0]);
		return 2;
	}
	if (output_path(&client.opts, ".csv", csv_path) != 0 ||
			output_path(&client.opts, ".json", json_path) != 0)
		return 2;
	if (open_client(&client) != 0)
		goto out;

	fprintf(stderr,
			"run %08" PRIx32 ": up to %" PRIu32 " trials, %" PRIu32 " chaff packets, "
			"kernel timestamps via %s\n",
			client.run_id, client.opts.trials, client.opts.chaff, wan_timestamp_source());
	started_ns = wan_realtime_ns();
	run_trials(&client);
	finished_ns = wan_realtime_ns();

	if (write_csv(&client, csv_path) != 0)
		goto out;
	run_status = stop_requested ? "interrupted" : "complete";
	if (write_metadata(&client, json_path, run_status, started_ns, finished_ns) != 0)
		goto out;

	fprintf(stderr, "%" PRIu32 " trials written to %s\n", client.started_trials, csv_path);
	status = stop_requested ? 130 : EXIT_SUCCESS;

out:
	close_client(&client);
	return status;
}
