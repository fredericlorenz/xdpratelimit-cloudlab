// SPDX-License-Identifier: GPL-2.0
#define _GNU_SOURCE
#include "wan_common.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <time.h>

#if defined(SO_TIMESTAMPNS) && !defined(WAN_FORCE_SO_TIMESTAMP)
#define WAN_TS_OPTION SO_TIMESTAMPNS
#define WAN_TS_MESSAGE SCM_TIMESTAMPNS
#define WAN_TS_NANOSECONDS 1
#else
#define WAN_TS_OPTION SO_TIMESTAMP
#define WAN_TS_MESSAGE SCM_TIMESTAMP
#define WAN_TS_NANOSECONDS 0
#endif

static void put16(unsigned char *p, uint16_t value) {
	p[0] = (unsigned char)(value >> 8);
	p[1] = (unsigned char)value;
}

static void put32(unsigned char *p, uint32_t value) {
	put16(p, (uint16_t)(value >> 16));
	put16(p + 2, (uint16_t)value);
}

static void put64(unsigned char *p, uint64_t value) {
	put32(p, (uint32_t)(value >> 32));
	put32(p + 4, (uint32_t)value);
}

static uint16_t get16(const unsigned char *p) {
	return (uint16_t)((p[0] << 8) | p[1]);
}

static uint32_t get32(const unsigned char *p) {
	return ((uint32_t)get16(p) << 16) | get16(p + 2);
}

static uint64_t get64(const unsigned char *p) {
	return ((uint64_t)get32(p) << 32) | get32(p + 4);
}

void wan_encode(unsigned char *buffer, const struct wan_fields *fields) {
	put32(buffer, fields->magic);
	put32(buffer + 4, fields->run_id);
	put32(buffer + 8, fields->trial);
	put16(buffer + 12, fields->kind);
	put16(buffer + 14, fields->index);
	put64(buffer + 16, fields->server_rx_ns);
	put64(buffer + 24, fields->server_tx_ns);
}

int wan_decode(const unsigned char *buffer, size_t length, struct wan_fields *fields) {
	if (length < WAN_HEADER_BYTES)
		return -1;

	fields->magic = get32(buffer);
	if (fields->magic != WAN_MAGIC)
		return -1;

	fields->run_id = get32(buffer + 4);
	fields->trial = get32(buffer + 8);
	fields->kind = get16(buffer + 12);
	fields->index = get16(buffer + 14);
	fields->server_rx_ns = get64(buffer + 16);
	fields->server_tx_ns = get64(buffer + 24);
	return fields->kind <= WAN_KIND_CHAFF ? 0 : -1;
}

void wan_set_server_times(unsigned char *buffer, uint64_t rx_ns, uint64_t tx_ns) {
	put64(buffer + 16, rx_ns);
	put64(buffer + 24, tx_ns);
}

static uint64_t clock_ns(clockid_t clock) {
	struct timespec now;

	clock_gettime(clock, &now);
	return (uint64_t)now.tv_sec * 1000000000ULL + (uint64_t)now.tv_nsec;
}

uint64_t wan_realtime_ns(void) {
	return clock_ns(CLOCK_REALTIME);
}

uint64_t wan_monotonic_ns(void) {
	return clock_ns(CLOCK_MONOTONIC);
}

int wan_enable_rx_timestamps(int sock) {
	int enabled = 1;

	return setsockopt(sock, SOL_SOCKET, WAN_TS_OPTION, &enabled, sizeof(enabled));
}

const char *wan_timestamp_source(void) {
	return WAN_TS_NANOSECONDS ? "SO_TIMESTAMPNS" : "SO_TIMESTAMP";
}

uint32_t wan_timestamp_resolution_ns(void) {
	return WAN_TS_NANOSECONDS ? 1 : 1000;
}

static uint64_t control_timestamp_ns(const struct cmsghdr *header) {
#if WAN_TS_NANOSECONDS
	struct timespec stamp;

	memcpy(&stamp, CMSG_DATA(header), sizeof(stamp));
	return (uint64_t)stamp.tv_sec * 1000000000ULL + (uint64_t)stamp.tv_nsec;
#else
	struct timeval stamp;

	memcpy(&stamp, CMSG_DATA(header), sizeof(stamp));
	return (uint64_t)stamp.tv_sec * 1000000000ULL + (uint64_t)stamp.tv_usec * 1000ULL;
#endif
}

ssize_t wan_receive(int sock, unsigned char *buffer, size_t length, int flags,
		struct sockaddr_in *peer, uint64_t *kernel_rx_ns) {
	union {
		char buffer[CMSG_SPACE(sizeof(struct timespec)) + CMSG_SPACE(sizeof(struct timeval)) + 64];
		struct cmsghdr align;
	} control;
	struct iovec iov = { .iov_base = buffer, .iov_len = length };
	struct msghdr message;
	ssize_t received;

	memset(&message, 0, sizeof(message));
	message.msg_name = peer;
	message.msg_namelen = peer ? sizeof(*peer) : 0;
	message.msg_iov = &iov;
	message.msg_iovlen = 1;
	message.msg_control = control.buffer;
	message.msg_controllen = sizeof(control.buffer);
	*kernel_rx_ns = 0;

	received = recvmsg(sock, &message, flags);
	if (received < 0)
		return received;
	if (message.msg_flags & MSG_TRUNC)
		return 0;

	for (struct cmsghdr *header = CMSG_FIRSTHDR(&message); header;
			header = CMSG_NXTHDR(&message, header)) {
		if (header->cmsg_level == SOL_SOCKET && header->cmsg_type == WAN_TS_MESSAGE)
			*kernel_rx_ns = control_timestamp_ns(header);
	}
	return received;
}

int wan_parse_u32(const char *text, uint32_t minimum, uint32_t maximum, uint32_t *value) {
	char *end = NULL;
	unsigned long long parsed;

	if (!text || !*text || *text == '-')
		return -1;

	errno = 0;
	parsed = strtoull(text, &end, 10);
	if (errno || !end || *end || parsed < minimum || parsed > maximum)
		return -1;

	*value = (uint32_t)parsed;
	return 0;
}
