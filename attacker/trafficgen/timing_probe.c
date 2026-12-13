// SPDX-License-Identifier: GPL-2.0
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "timing_internal.h"

#define TIMING_PROBE_MAGIC 0x52535354u

static uint64_t timespec_ns(const struct timespec *time) {
	return (uint64_t)time->tv_sec * 1000000000ULL + (uint64_t)time->tv_nsec;
}

static int read_probe_time(struct probe_time *stamp) {
	struct timespec realtime;

	stamp->monotonic_ns = monotonic_ns();
	if (stamp->monotonic_ns == 0 || clock_gettime(CLOCK_REALTIME, &realtime) != 0)
		return -1;

	stamp->realtime_ns = timespec_ns(&realtime);

	return 0;
}

// A missing stamp or a realtime step leaves the kernel RTT unset
static uint64_t kernel_rtt_ns(uint64_t received_ns, const struct probe_time *started) {
	return received_ns > started->realtime_ns ? received_ns - started->realtime_ns : 0;
}

int open_probe_socket(const struct tg_options *opts, const struct flow_tuple *probe) {
	struct sockaddr_in local = {
		.sin_family = AF_INET,
		.sin_port = probe->sport_be,
		.sin_addr.s_addr = probe->saddr_be,
	};
	struct sockaddr_in remote = {
		.sin_family = AF_INET,
		.sin_port = probe->dport_be,
		.sin_addr.s_addr = probe->daddr_be,
	};
	socklen_t ifname_len = (socklen_t)strlen(opts->ifname) + 1;
	int enabled = 1;
	int sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);

	if (sock < 0) {
		perror("socket timing probe");
		return -1;
	}

	if (setsockopt(sock, SOL_SOCKET, SO_BINDTODEVICE, opts->ifname, ifname_len) != 0) {
		perror("setsockopt timing probe SO_BINDTODEVICE");
		close(sock);
		return -1;
	}

	// Kernel receive timestamps record when a reply arrived, not when this
	// process got around to reading it while it was still sending chaff.
	if (setsockopt(sock, SOL_SOCKET, SO_TIMESTAMPNS, &enabled, sizeof(enabled)) != 0) {
		perror("setsockopt timing probe SO_TIMESTAMPNS");
		close(sock);
		return -1;
	}

	if (bind(sock, (struct sockaddr *)&local, sizeof(local)) != 0) {
		perror("bind timing probe");
		close(sock);
		return -1;
	}

	if (connect(sock, (struct sockaddr *)&remote, sizeof(remote)) != 0) {
		perror("connect timing probe");
		close(sock);
		return -1;
	}

	return sock;
}

// Returns the datagram length, or -1 with errno set. A truncated datagram
// reports length 0 so that it can never match an expected payload.
static ssize_t receive_probe_message(int sock, struct timing_probe_payload *payload,
		uint64_t *kernel_realtime_ns) {
	union {
		char buffer[CMSG_SPACE(sizeof(struct timespec))];
		struct cmsghdr align;
	} control;
	struct iovec vector = {
		.iov_base = payload,
		.iov_len = sizeof(*payload),
	};
	struct msghdr message = {
		.msg_iov = &vector,
		.msg_iovlen = 1,
		.msg_control = control.buffer,
		.msg_controllen = sizeof(control.buffer),
	};
	struct cmsghdr *cmsg;
	ssize_t length = recvmsg(sock, &message, 0);

	*kernel_realtime_ns = 0;
	if (length < 0)
		return length;

	if (message.msg_flags & MSG_TRUNC)
		return 0;

	for (cmsg = CMSG_FIRSTHDR(&message); cmsg; cmsg = CMSG_NXTHDR(&message, cmsg)) {
		struct timespec stamp;

		if (cmsg->cmsg_level != SOL_SOCKET || cmsg->cmsg_type != SCM_TIMESTAMPNS)
			continue;
		if (cmsg->cmsg_len < CMSG_LEN(sizeof(stamp)))
			continue;

		memcpy(&stamp, CMSG_DATA(cmsg), sizeof(stamp));
		*kernel_realtime_ns = timespec_ns(&stamp);
	}

	return length;
}

int receive_probe_batch(int sock, const struct timing_probe_payload *expected,
		const struct probe_time *started, uint32_t count, uint32_t timeout_ms, uint64_t *rtts_ns,
		uint64_t *kernel_rtts_ns, uint8_t *received) {
	if (count == 0)
		return 0;

	uint64_t deadline_ns = started[count - 1].monotonic_ns + (uint64_t)timeout_ms * 1000000ULL;
	uint32_t received_count = 0;

	while (received_count < count) {
		struct timing_probe_payload payload;
		struct pollfd descriptor = { .fd = sock, .events = POLLIN };
		uint64_t now_ns = monotonic_ns();
		uint64_t kernel_realtime_ns;
		int remaining_ms;
		int status;

		if (now_ns == 0 || now_ns >= deadline_ns)
			break;

		remaining_ms = (int)((deadline_ns - now_ns + 999999ULL) / 1000000ULL);
		status = poll(&descriptor, 1, remaining_ms);

		if (status < 0 && errno == EINTR)
			continue;
		if (status < 0) {
			perror("poll timing probes");
			return -1;
		}

		if (status == 0)
			break;

		ssize_t length = receive_probe_message(sock, &payload, &kernel_realtime_ns);

		if (length < 0 && errno == EINTR)
			continue;
		if (length < 0) {
			perror("recvmsg timing probe");
			return -1;
		}

		if (length != (ssize_t)sizeof(payload))
			continue;

		for (uint32_t i = 0; i < count; i++) {
			if (received[i] || memcmp(&payload, &expected[i], sizeof(payload)) != 0)
				continue;

			uint64_t finished_ns = monotonic_ns();

			if (finished_ns == 0)
				return -1;

			received[i] = 1;
			rtts_ns[i] = finished_ns - started[i].monotonic_ns;

			if (kernel_rtts_ns)
				kernel_rtts_ns[i] = kernel_rtt_ns(kernel_realtime_ns, &started[i]);

			received_count++;
			break;
		}
	}

	return (int)received_count;
}

int receive_matching_probe(int sock, const struct timing_probe_payload *expected,
		uint32_t timeout_ms, const struct probe_time *started, struct probe_rtt *rtt) {
	uint8_t received = 0;

	return receive_probe_batch(sock, expected, started, 1, timeout_ms, &rtt->user_ns,
			&rtt->kernel_ns, &received);
}

int start_probe(int sock, uint32_t sequence, uint32_t trial, uint32_t phase,
		struct timing_probe_payload *payload, struct probe_time *started) {
	ssize_t sent;

	*payload = (struct timing_probe_payload){
		.magic_be = htonl(TIMING_PROBE_MAGIC),
		.sequence_be = htonl(sequence),
		.trial_be = htonl(trial),
		.phase_be = htonl(phase),
	};

	if (read_probe_time(started) != 0)
		return -1;

	sent = send(sock, payload, sizeof(*payload), 0);

	if (sent != (ssize_t)sizeof(*payload)) {
		perror("send timing probe");
		return -1;
	}

	return 0;
}

int measure_probe(int sock, uint32_t sequence, uint32_t trial, uint32_t phase, uint32_t timeout_ms,
		struct probe_rtt *rtt, struct probe_time *started_out) {
	struct timing_probe_payload payload;
	struct probe_time started;

	if (start_probe(sock, sequence, trial, phase, &payload, &started) != 0)
		return -1;

	if (started_out)
		*started_out = started;

	return receive_matching_probe(sock, &payload, timeout_ms, &started, rtt);
}
