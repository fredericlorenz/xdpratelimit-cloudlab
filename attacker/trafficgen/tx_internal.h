// SPDX-License-Identifier: GPL-2.0
#ifndef TX_INTERNAL_H
#define TX_INTERNAL_H

#include <sys/types.h>

#include "trafficgen.h"

struct tx_context {
	int sock;
	struct sockaddr_in dst;
	uint64_t start_ns;
	uint64_t next_send_ns;
	uint64_t packet_index;
	uint32_t rate_pps;
	uint32_t packet_size;
};

uint64_t monotonic_ns(void);
int checked_packet_count(size_t tuples, uint32_t packets_per_tuple, size_t *total);
size_t scheduled_tuple_index(size_t logical_index, size_t num_tuples,
			     uint32_t packets_per_tuple, int interleave);
int open_tx_context(const struct tg_options *opts, struct tx_context *tx);
void close_tx_context(struct tx_context *tx);
ssize_t send_sequence(struct tx_context *tx, const struct flow_tuple *tuples,
		      size_t num_tuples, uint32_t packets_per_tuple, int interleave);

#endif
