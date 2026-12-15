// SPDX-License-Identifier: GPL-2.0
#define _GNU_SOURCE
#include "json_writer.h"
#include "wan_common.h"

#include <arpa/inet.h>
#include <errno.h>
#include <getopt.h>
#include <inttypes.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#define MAX_ALLOWED 16
#define FLAG_ECHOED 1u // The probe was echoed
#define FLAG_NO_KERNEL_TIMESTAMP 2u // rx_ns is the user-space time

// One 24-byte record per packet in the binary log, in the byte order stated in the JSON metadata
struct log_record {
	uint32_t run_id;
	uint32_t trial;
	uint16_t kind;
	uint16_t index;
	uint16_t source_port;
	uint16_t flags;
	uint64_t rx_ns; // Kernel receive time on the realtime clock
};

_Static_assert(sizeof(struct log_record) == 24, "log record layout");

struct server_options {
	const char *bind_address;
	uint32_t echo_port;
	uint32_t chaff_port;
	struct in_addr allowed[MAX_ALLOWED];
	uint32_t allowed_count;
	int allow_any;
	uint32_t duration_s;
	const char *log_path;
	int overwrite;
};

struct server_counts {
	uint64_t echoed;
	uint64_t chaff_logged;
	uint64_t rejected_source;
	uint64_t malformed;
	uint64_t send_errors;
	uint64_t missing_timestamps;
	uint64_t log_errors;
};

struct server {
	struct server_options opts;
	struct server_counts counts;
	char metadata_path[4096];
	int echo_sock;
	int chaff_sock;
	FILE *log;
};

static volatile sig_atomic_t stop_requested;

static void request_stop(int signal_number) {
	(void)signal_number;
	stop_requested = 1;
}

static void usage(const char *program) {
	fprintf(stderr,
			"Usage: %s --allow CLIENT_IP [--allow ...] --log PATH [options]\n"
			"  --allow ADDRESS     answer this client address (repeatable, up to %d)\n"
			"  --allow-any         answer every source (only for closed test networks)\n"
			"  --bind ADDRESS      local IPv4 address (default 0.0.0.0)\n"
			"  --echo-port PORT    echo port (default 41234)\n"
			"  --chaff-port PORT   logging-only chaff port (default 41235)\n"
			"  --duration-s S      exit after S seconds (default 3600)\n"
			"  --log PATH          binary arrival log, metadata goes to PATH.json\n"
			"  --overwrite         replace an existing log\n",
			program, MAX_ALLOWED);
}

static int add_allowed(struct server_options *opts, const char *address) {
	if (opts->allowed_count >= MAX_ALLOWED)
		return -1;
	if (inet_pton(AF_INET, address, &opts->allowed[opts->allowed_count]) != 1)
		return -1;

	opts->allowed_count++;
	return 0;
}

static int parse_option(int option, const char *arg, struct server_options *opts) {
	switch (option) {
	case 'a':
		return add_allowed(opts, arg);
	case 'A':
		opts->allow_any = 1;
		return 0;
	case 'b':
		opts->bind_address = arg;
		return 0;
	case 'e':
		return wan_parse_u32(arg, 1, 65535, &opts->echo_port);
	case 'c':
		return wan_parse_u32(arg, 1, 65535, &opts->chaff_port);
	case 'd':
		return wan_parse_u32(arg, 1, 7 * 86400, &opts->duration_s);
	case 'l':
		opts->log_path = arg;
		return 0;
	case 'O':
		opts->overwrite = 1;
		return 0;
	default:
		return -1;
	}
}

static int parse_options(int argc, char **argv, struct server_options *opts) {
	static const struct option options[] = {
		{ "allow", required_argument, NULL, 'a' },
		{ "allow-any", no_argument, NULL, 'A' },
		{ "bind", required_argument, NULL, 'b' },
		{ "echo-port", required_argument, NULL, 'e' },
		{ "chaff-port", required_argument, NULL, 'c' },
		{ "duration-s", required_argument, NULL, 'd' },
		{ "log", required_argument, NULL, 'l' },
		{ "overwrite", no_argument, NULL, 'O' },
		{ "help", no_argument, NULL, 'h' },
		{ NULL, 0, NULL, 0 },
	};
	int option;
	int option_index = 0;

	*opts = (struct server_options){
		.bind_address = "0.0.0.0",
		.echo_port = 41234,
		.chaff_port = 41235,
		.duration_s = 3600,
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

	if (optind != argc || !opts->log_path) {
		fprintf(stderr, "--log is required\n");
		return -1;
	}
	if (!opts->allowed_count && !opts->allow_any) {
		fprintf(stderr, "give at least one --allow address or --allow-any\n");
		return -1;
	}
	if (opts->echo_port == opts->chaff_port) {
		fprintf(stderr, "echo and chaff ports must differ\n");
		return -1;
	}
	return 0;
}

static int open_server_socket(const char *address, uint32_t port) {
	struct sockaddr_in local = { .sin_family = AF_INET, .sin_port = htons((uint16_t)port) };
	int buffer_bytes = 8 << 20;
	int sock;

	if (inet_pton(AF_INET, address, &local.sin_addr) != 1) {
		fprintf(stderr, "invalid --bind address\n");
		return -1;
	}

	sock = socket(AF_INET, SOCK_DGRAM, 0);
	if (sock < 0) {
		perror("socket");
		return -1;
	}

	// A larger receive buffer only reduces drops during bursts, so a failure is not fatal
	setsockopt(sock, SOL_SOCKET, SO_RCVBUF, &buffer_bytes, sizeof(buffer_bytes));
	if (bind(sock, (struct sockaddr *)&local, sizeof(local)) != 0 ||
			wan_enable_rx_timestamps(sock) != 0) {
		perror("bind or enable timestamps");
		close(sock);
		return -1;
	}
	return sock;
}

static int source_allowed(const struct server_options *opts, const struct sockaddr_in *peer) {
	if (opts->allow_any)
		return 1;

	for (uint32_t i = 0; i < opts->allowed_count; i++) {
		if (opts->allowed[i].s_addr == peer->sin_addr.s_addr)
			return 1;
	}
	return 0;
}

static void log_packet(struct server *server, const struct wan_fields *fields,
		const struct sockaddr_in *peer, uint64_t rx_ns, uint16_t flags) {
	struct log_record record = {
		.run_id = fields->run_id,
		.trial = fields->trial,
		.kind = fields->kind,
		.index = fields->index,
		.source_port = ntohs(peer->sin_port),
		.flags = flags,
		.rx_ns = rx_ns,
	};

	if (fwrite(&record, sizeof(record), 1, server->log) != 1)
		server->counts.log_errors++;
}

// Sends the probe back with the server times filled in. Returns FLAG_ECHOED or 0 on a send error.
static uint16_t echo_probe(struct server *server, unsigned char *buffer, ssize_t length,
		const struct sockaddr_in *peer, uint64_t rx_ns) {
	wan_set_server_times(buffer, rx_ns, wan_realtime_ns());
	if (sendto(server->echo_sock, buffer, (size_t)length, 0, (const struct sockaddr *)peer,
				sizeof(*peer)) != length) {
		server->counts.send_errors++;
		return 0;
	}

	server->counts.echoed++;
	return FLAG_ECHOED;
}

// Reads every queued datagram. Probes on the echo socket are echoed, chaff is only logged.
static void handle_socket(struct server *server, int sock, int echo) {
	unsigned char buffer[2048];

	for (;;) {
		struct sockaddr_in peer;
		struct wan_fields fields;
		uint64_t rx_ns;
		uint16_t flags = 0;
		ssize_t length = wan_receive(sock, buffer, sizeof(buffer), MSG_DONTWAIT, &peer, &rx_ns);

		if (length < 0) {
			if (errno == EINTR)
				continue;
			if (errno != EAGAIN && errno != EWOULDBLOCK)
				perror("recvmsg");
			return;
		}

		if (!source_allowed(&server->opts, &peer)) {
			server->counts.rejected_source++;
			continue;
		}

		// Chaff belongs on the chaff port and probes on the echo port
		if (wan_decode(buffer, (size_t)length, &fields) != 0 ||
				(fields.kind == WAN_KIND_CHAFF) == echo) {
			server->counts.malformed++;
			continue;
		}

		if (!rx_ns) {
			rx_ns = wan_realtime_ns();
			flags |= FLAG_NO_KERNEL_TIMESTAMP;
			server->counts.missing_timestamps++;
		}

		if (echo)
			flags |= echo_probe(server, buffer, length, &peer, rx_ns);
		else
			server->counts.chaff_logged++;
		log_packet(server, &fields, &peer, rx_ns, flags);
	}
}

static void write_counts(struct json_writer *json, const struct server_counts *counts) {
	json_begin_object(json, "counts");
	json_u64(json, "echoed", counts->echoed);
	json_u64(json, "chaff_logged", counts->chaff_logged);
	json_u64(json, "rejected_source", counts->rejected_source);
	json_u64(json, "malformed", counts->malformed);
	json_u64(json, "send_errors", counts->send_errors);
	json_u64(json, "missing_kernel_timestamps", counts->missing_timestamps);
	json_u64(json, "log_errors", counts->log_errors);
	json_end_object(json);
}

static void write_record_layout(struct json_writer *json) {
	static const char *const fields[] = { "run_id", "trial", "kind", "index", "source_port",
		"flags", "rx_ns" };
	const uint16_t probe = 1;

	json_u64(json, "record_bytes", sizeof(struct log_record));
	json_begin_array(json, "record_fields");
	for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++)
		json_string(json, NULL, fields[i]);
	json_end_array(json);
	json_string(json, "byte_order", *(const unsigned char *)&probe ? "little" : "big");
}

static int write_metadata(const struct server *server, uint64_t started_ns, const char *status) {
	const struct server_options *opts = &server->opts;
	struct json_writer json;
	FILE *output = fopen(server->metadata_path, "w");
	int result;

	if (!output) {
		perror(server->metadata_path);
		return -1;
	}

	json_init(&json, output);
	json_set_indent(&json, 2);
	json_begin_object(&json, NULL);
	json_u64(&json, "schema_version", 1);
	json_string(&json, "kind", "wan-echo-server-log");
	json_string(&json, "status", status);
	write_record_layout(&json);
	json_string(&json, "timestamp_source", wan_timestamp_source());
	json_u64(&json, "timestamp_resolution_ns", wan_timestamp_resolution_ns());
	json_u64(&json, "started_realtime_ns", started_ns);
	json_u64(&json, "finished_realtime_ns", wan_realtime_ns());
	json_u64(&json, "echo_port", opts->echo_port);
	json_u64(&json, "chaff_port", opts->chaff_port);
	json_u64(&json, "allowed_sources", opts->allowed_count);
	json_bool(&json, "allow_any", opts->allow_any);
	write_counts(&json, &server->counts);
	json_end_object(&json);

	result = json_finish(&json);
	if (fclose(output) != 0)
		result = -1;
	if (result != 0)
		fprintf(stderr, "could not write %s\n", server->metadata_path);
	return result;
}

// Refuses to replace an earlier log unless --overwrite is given
static int check_log_paths(struct server *server) {
	const char *log_path = server->opts.log_path;
	size_t size = sizeof(server->metadata_path);
	int length = snprintf(server->metadata_path, size, "%s.json", log_path);
	struct stat info;

	if (length < 0 || (size_t)length >= size) {
		fprintf(stderr, "log path is too long\n");
		return -1;
	}

	if (server->opts.overwrite)
		return 0;
	if (stat(log_path, &info) == 0 || stat(server->metadata_path, &info) == 0) {
		fprintf(stderr, "log already exists: %s (use --overwrite)\n", log_path);
		return -1;
	}
	return 0;
}

static int open_server(struct server *server) {
	const struct server_options *opts = &server->opts;
	struct sigaction action = { .sa_handler = request_stop };

	server->echo_sock = open_server_socket(opts->bind_address, opts->echo_port);
	server->chaff_sock = open_server_socket(opts->bind_address, opts->chaff_port);
	if (server->echo_sock < 0 || server->chaff_sock < 0)
		return -1;

	server->log = fopen(opts->log_path, "wb");
	if (!server->log) {
		perror(opts->log_path);
		return -1;
	}
	setvbuf(server->log, NULL, _IOFBF, 1 << 20);

	sigemptyset(&action.sa_mask);
	sigaction(SIGINT, &action, NULL);
	sigaction(SIGTERM, &action, NULL);
	return 0;
}

// Serves both ports until the duration ends or a signal arrives
static void serve(struct server *server) {
	struct pollfd fds[2] = {
		{ .fd = server->echo_sock, .events = POLLIN },
		{ .fd = server->chaff_sock, .events = POLLIN },
	};
	uint64_t deadline = wan_monotonic_ns() + (uint64_t)server->opts.duration_s * 1000000000ULL;

	fprintf(stderr,
			"echo on port %" PRIu32 ", chaff log on port %" PRIu32 ", timestamps via %s, "
			"exiting after %" PRIu32 " s\n",
			server->opts.echo_port, server->opts.chaff_port, wan_timestamp_source(),
			server->opts.duration_s);

	while (!stop_requested && wan_monotonic_ns() < deadline) {
		int ready = poll(fds, 2, 100);

		if (ready < 0) {
			if (errno == EINTR)
				continue;
			perror("poll");
			return;
		}

		if (fds[0].revents & POLLIN)
			handle_socket(server, server->echo_sock, 1);
		if (fds[1].revents & POLLIN)
			handle_socket(server, server->chaff_sock, 0);
	}
}

static void close_server(struct server *server) {
	if (server->log)
		fclose(server->log);
	if (server->echo_sock >= 0)
		close(server->echo_sock);
	if (server->chaff_sock >= 0)
		close(server->chaff_sock);
}

int main(int argc, char **argv) {
	struct server server = { .echo_sock = -1, .chaff_sock = -1 };
	uint64_t started_ns;
	int status = EXIT_FAILURE;

	if (parse_options(argc, argv, &server.opts) != 0) {
		usage(argv[0]);
		return 2;
	}
	if (check_log_paths(&server) != 0)
		return 2;

	if (open_server(&server) != 0) {
		close_server(&server);
		return EXIT_FAILURE;
	}

	started_ns = wan_realtime_ns();
	serve(&server);

	if (fclose(server.log) != 0) {
		perror(server.opts.log_path);
		server.counts.log_errors++;
	}
	server.log = NULL;

	if (write_metadata(&server, started_ns, stop_requested ? "interrupted" : "complete") == 0)
		status = EXIT_SUCCESS;
	fprintf(stderr, "echoed %" PRIu64 ", chaff logged %" PRIu64 ", rejected %" PRIu64 "\n",
			server.counts.echoed, server.counts.chaff_logged, server.counts.rejected_source);

	close_server(&server);
	return status;
}
