// SPDX-License-Identifier: GPL-2.0
// Inline helpers of the sketch, protected table and sender validation
#ifndef RATELIMIT_MITIGATION_HELPERS_BPF_H
#define RATELIMIT_MITIGATION_HELPERS_BPF_H

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#include "ratelimit_mitigation_maps.bpf.h"

static __always_inline int is_auth_packet(struct xdp_md *ctx, const struct rl_auth_config *auth) {
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;
	struct ethhdr *eth = data;
	struct iphdr *ip;
	struct udphdr *udp;
	__u8 *magic;
	__u32 ihl_len;

	if ((void *)(eth + 1) > data_end || eth->h_proto != bpf_htons(ETH_P_IP))
		return 0;

	ip = (void *)(eth + 1);
	if ((void *)(ip + 1) > data_end)
		return 0;
	if (ip->version != 4 || ip->ihl < 5 || ip->protocol != IPPROTO_UDP)
		return 0;
	if (ip->daddr != auth->daddr || (bpf_ntohs(ip->frag_off) & 0x3fff))
		return 0;

	ihl_len = (__u32)ip->ihl * 4;
	udp = (void *)ip + ihl_len;
	if ((void *)(udp + 1) > data_end)
		return 0;
	if (udp->dest != auth->port || bpf_ntohs(udp->len) != sizeof(*udp) + RL_AUTH_PACKET_LEN)
		return 0;
	if (bpf_ntohs(ip->tot_len) != ihl_len + sizeof(*udp) + RL_AUTH_PACKET_LEN)
		return 0;

	magic = (void *)(udp + 1);
	if ((void *)magic + RL_AUTH_PACKET_LEN > data_end)
		return 0;
	return magic[0] == 'R' && magic[1] == 'V' && magic[3] == '1' &&
			(magic[2] == 'Q' || magic[2] == 'R');
}

static __always_inline int allow_auth_packet(const struct rl_auth_config *auth, __u64 now) {
	const __u32 zero = 0;
	__u64 *tat = bpf_map_lookup_elem(&rl_auth_gate, &zero);

	if (!tat || auth->interval_ns == 0)
		return 0;
#pragma unroll
	for (int attempt = 0; attempt < GCRA_CAS_RETRIES; attempt++) {
		__u64 prior = *tat;
		__u64 allow_at = prior > auth->tolerance_ns ? prior - auth->tolerance_ns : 0;
		__u64 next = (prior > now ? prior : now) + auth->interval_ns;

		if (now < allow_at)
			return 0;
		if (__sync_val_compare_and_swap(tat, prior, next) == prior)
			return 1;
	}
	return 0;
}

static __always_inline __u32 sketch_column(const struct rl_config *config, const struct rl_key *key,
		__u32 row) {
	__u32 hash = (__u32)key->saddr ^ (__u32)config->sketch_seed ^
			(__u32)(config->sketch_seed >> 32) ^ (row * 0x9e3779b9U);

	// An inexpensive, seeded 32-bit mixer. The per-row salt prevents a
	// collision in one row from automatically repeating in every row.
	hash ^= hash >> 16;
	hash *= 0x7feb352dU;
	hash ^= hash >> 15;
	hash *= 0x846ca68bU;
	hash ^= hash >> 16;
	return hash & (config->sketch_columns - 1);
}

static __always_inline int sketch_estimate(const struct rl_config *config, const struct rl_key *key,
		__u64 *tat_out) {
	__u64 estimate = ~0ULL;

#pragma unroll
	for (__u32 row = 0; row < RL_SKETCH_MAX_ROWS; row++) {
		if (row >= config->sketch_rows)
			break;
		__u32 index = row * config->sketch_columns + sketch_column(config, key, row);
		__u64 *cell = bpf_map_lookup_elem(&rl_sketch_tat, &index);
		__u64 value;
		if (!cell)
			return 0;
		value = *cell;
		if (value < estimate)
			estimate = value;
	}
	*tat_out = estimate;
	return 1;
}

static __always_inline int sketch_reserve(const struct rl_config *config, const struct rl_key *key,
		__u64 tat) {
#pragma unroll
	for (__u32 row = 0; row < RL_SKETCH_MAX_ROWS; row++) {
		if (row >= config->sketch_rows)
			break;
		__u32 index = row * config->sketch_columns + sketch_column(config, key, row);
		__u64 *cell = bpf_map_lookup_elem(&rl_sketch_tat, &index);
		int done = 0;
		if (!cell)
			return 0;

#pragma unroll
		for (int attempt = 0; attempt < GCRA_CAS_RETRIES; attempt++) {
			__u64 old = *cell;
			if (old >= tat || __sync_val_compare_and_swap(cell, old, tat) == old) {
				done = 1;
				break;
			}
		}
		if (!done)
			return 0;
	}
	return 1;
}

static __always_inline struct rl_protpen_table_bucket *
protpen_table_bucket(const struct rl_protpen_table_config *protpen_table_config, __be32 saddr) {
	__u32 index = protpen_table_bucket_index(protpen_table_config, saddr);

	return bpf_map_lookup_elem(&rl_protpen_tbl, &index);
}

static __always_inline enum protpen_table_result
apply_protpen_table(struct rl_protpen_table_bucket *bucket, __u32 ways, __be32 saddr,
		const struct rl_config *config, __u64 now, __u64 *prior_tat) {
	enum protpen_table_result result = PROTPEN_TABLE_MISS;

	bpf_spin_lock(&bucket->lock);
	for (__u32 i = 0; i < RL_PROTPEN_TABLE_MAX_WAYS; i++) {
		if (i >= ways)
			break;
		struct rl_protpen_table_slot *slot = &bucket->slots[i];
		if (!slot->occupied || slot->saddr != saddr)
			continue;

		__u64 tat = slot->tat;
		__u64 allow_at = tat > config->tolerance_ns ? tat - config->tolerance_ns : 0;
		*prior_tat = tat;
		if (now < allow_at) {
			result = PROTPEN_TABLE_DROP;
		} else {
			slot->tat = (tat > now ? tat : now) + config->interval_ns;
			result = PROTPEN_TABLE_PASS;
		}
		break;
	}
	bpf_spin_unlock(&bucket->lock);
	return result;
}

static __always_inline enum protpen_table_promotion_result
promote_protpen_table(struct rl_protpen_table_bucket *bucket, __u32 ways, __be32 saddr,
		struct rl_entry *entry, __u64 now) {
	struct rl_protpen_table_slot *free_slot = NULL;
	int reused = 0;
	int marked = 0;
	__u64 tat = 0;

	bpf_spin_lock(&bucket->lock);
	for (__u32 i = 0; i < RL_PROTPEN_TABLE_MAX_WAYS; i++) {
		if (i >= ways)
			break;
		struct rl_protpen_table_slot *slot = &bucket->slots[i];
		if (slot->occupied && slot->saddr == saddr) {
			free_slot = slot;
			reused = 0;
			break;
		}
		if (!free_slot && (!slot->occupied || slot->tat <= now)) {
			free_slot = slot;
			reused = slot->occupied;
		}
	}
	if (!free_slot) {
		bpf_spin_unlock(&bucket->lock);
		return PROTPEN_TABLE_PROMOTION_FULL;
	}

#pragma unroll
	for (int attempt = 0; attempt < GCRA_CAS_RETRIES; attempt++) {
		tat = entry->tat;
		if (TABLE_VARIANT && (tat & RL_PROTPEN_TABLE_TAT_MARK))
			break;
		if (__sync_val_compare_and_swap(&entry->tat, tat, tat | RL_PROTPEN_TABLE_TAT_MARK) == tat) {
			marked = 1;
			break;
		}
	}
	if (!marked) {
		bpf_spin_unlock(&bucket->lock);
		return PROTPEN_TABLE_PROMOTION_RACE;
	}

	if (free_slot->occupied && free_slot->saddr == saddr && tat < free_slot->tat)
		tat = free_slot->tat;
	free_slot->saddr = saddr;
	free_slot->tat = tat;
	free_slot->occupied = 1;
	bpf_spin_unlock(&bucket->lock);
	return reused ? PROTPEN_TABLE_PROMOTION_REUSED : PROTPEN_TABLE_PROMOTION_OK;
}

#endif // RATELIMIT_MITIGATION_HELPERS_BPF_H
