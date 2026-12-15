// SPDX-License-Identifier: GPL-2.0
#ifndef WAN_COMMON_H
#define WAN_COMMON_H

#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

// Every packet starts with a 32-byte header in network byte order. The echo server fills in its
// receive and send times before returning a probe.
#define WAN_MAGIC 0x57414e54u // "WANT"
#define WAN_HEADER_BYTES 32
#define WAN_MAX_PAYLOAD_BYTES 1400

enum wan_kind {
	WAN_KIND_WAITED = 0, // Baseline probe whose reply is awaited before the burst
	WAN_KIND_BASELINE = 1, // Baseline probe sent right before the burst
	WAN_KIND_LOADED = 2, // Probe sent in the middle of the burst
	WAN_KIND_CHAFF = 3, // Burst packet, logged by the server and never echoed
};

struct wan_fields {
	uint32_t magic;
	uint32_t run_id;
	uint32_t trial;
	uint16_t kind;
	uint16_t index;
	uint64_t server_rx_ns;
	uint64_t server_tx_ns;
};

void wan_encode(unsigned char *buffer, const struct wan_fields *fields);

// Returns -1 for a short datagram, a wrong magic or an unknown kind
int wan_decode(const unsigned char *buffer, size_t length, struct wan_fields *fields);

void wan_set_server_times(unsigned char *buffer, uint64_t rx_ns, uint64_t tx_ns);

uint64_t wan_realtime_ns(void);

uint64_t wan_monotonic_ns(void);

// Kernel receive timestamps use SO_TIMESTAMPNS on Linux (ns) and SO_TIMESTAMP on macOS and other
// BSDs (us). Both use the realtime clock.
int wan_enable_rx_timestamps(int sock);

const char *wan_timestamp_source(void);

uint32_t wan_timestamp_resolution_ns(void);

// Wraps recvmsg(). Returns the datagram length, 0 for a truncated datagram or -1 with errno set.
// kernel_rx_ns is 0 when no timestamp was attached.
ssize_t wan_receive(int sock, unsigned char *buffer, size_t length, int flags,
		struct sockaddr_in *peer, uint64_t *kernel_rx_ns);

int wan_parse_u32(const char *text, uint32_t minimum, uint32_t maximum, uint32_t *value);

#endif
