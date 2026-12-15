// SPDX-License-Identifier: GPL-2.0
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#include "ratelimit.h"
#include "ratelimit_maps.bpf.h"
#include "ratelimit_mitigation_maps.bpf.h"
#include "ratelimit_mitigation_helpers.bpf.h"
#include "ratelimit_helpers.bpf.h"

SEC("xdp")
int xdp_ratelimit(struct xdp_md *ctx) {
	const __u32 zero = 0;
	__u32 queue_id = ctx->rx_queue_index;
	struct rl_stats *global = bpf_map_lookup_elem(&rl_stats, &zero);
	struct rl_stats *queue = NULL;
	struct rl_auth_config *auth = bpf_map_lookup_elem(&rl_auth_cfg, &zero);
	struct rl_auth_stats *auth_stats = NULL;
	struct rl_config *config;
	struct rl_protpen_table_config *protpen_table_config;
	struct rl_protpen_table_stats *protpen_table_stats = NULL;
	struct rl_protpen_table_bucket *bucket = NULL;
	struct rl_entry *entry;
	struct rl_target_stats *target;
	struct rl_key key = {};
	__u32 *inflight = NULL;
	__u64 now;
	__u64 prior_tat = 0;
	__u64 initial_tat;
	__u64 created_ns;
	__u32 action;
	int inserted = 0;
	int guard_held = 0;
	int verdict = XDP_DROP;
	int result;
	enum protpen_table_result protpen_table_hit;

	if (!auth)
		return XDP_DROP;
	if (queue_id < MAX_QUEUES)
		queue = bpf_map_lookup_elem(&rl_queue_stats, &queue_id);

	if (auth && auth->enabled) {
		auth_stats = bpf_map_lookup_elem(&rl_auth_stats, &zero);
		if (is_auth_packet(ctx, auth)) {
			int allowed = allow_auth_packet(auth, bpf_ktime_get_ns());
			if (auth_stats) {
				if (allowed)
					auth_stats->control_passed++;
				else
					auth_stats->control_dropped++;
			}
			return allowed ? XDP_PASS : XDP_DROP;
		}
	}

	stats_rx(global, queue);

	config = bpf_map_lookup_elem(&rl_config, &zero);
	if (!config || config->interval_ns == 0 || config->key_mode > KEY_FLOW) {
		STATS_INC(global, queue, bypassed);
		return auth->enabled ? XDP_DROP : XDP_PASS;
	}

	result = parse_key(ctx, config->key_mode, &key);
	if (result == PARSE_DROP) {
		STATS_INC(global, queue, dropped);
		return XDP_DROP;
	}
	if (result != PARSE_OK) {
		STATS_INC(global, queue, bypassed);
		return XDP_PASS;
	}

	target = target_stats(config, &key);
	now = bpf_ktime_get_ns();

	protpen_table_config = bpf_map_lookup_elem(&rl_protpen_tcfg, &zero);
	if (!protpen_table_config)
		goto protpen_table_error;
	if (config->sketch_rows && protpen_table_config->buckets)
		goto protpen_table_error;
	if (TABLE_ACTIVE(protpen_table_config)) {
		__u32 buckets = protpen_table_config->buckets;
		__u32 ways = protpen_table_config->ways;

		if (ways < 1 || ways > RL_PROTPEN_TABLE_MAX_WAYS ||
				buckets > RL_PROTPEN_TABLE_MAX_BUCKETS || (buckets & (buckets - 1)))
			goto protpen_table_error;
		if (config->key_mode != KEY_SADDR || config->map_mode != RL_MAP_SHARED_LOCAL)
			goto protpen_table_error;
	}

	if (SKETCH_ACTIVE(config)) {
		__u32 column = sketch_column(config, &key, 0);
		inflight = bpf_map_lookup_elem(&rl_sketch_guard, &column);

		if (!inflight) {
			STATS_INC(global, queue, sketch_fail_drop);
			record_target_event(target, now, 0, 0, queue_id, RL_AUDIT_SKETCH_FAIL, 0);
			record_target_result(target, LIMIT_SKETCH_FAIL);
			STATS_INC(global, queue, dropped);
			goto out;
		}

		if (__sync_val_compare_and_swap(inflight, 0, 1) != 0) {
			STATS_INC(global, queue, sketch_busy_drop);
			record_target_event(target, now, 0, 0, queue_id, RL_AUDIT_SKETCH_BUSY, 0);
			record_target_result(target, LIMIT_SKETCH_FAIL);
			STATS_INC(global, queue, dropped);
			goto out;
		}
	}

	entry = bpf_map_lookup_elem(&rl_state, &key);
	if (!entry && SKETCH_ACTIVE(config))
		STATS_INC(global, queue, sketch_misses);

	if (TABLE_ACTIVE(protpen_table_config) &&
			(!entry || (entry->tat & RL_PROTPEN_TABLE_TAT_MARK))) {
		bucket = protpen_table_bucket(protpen_table_config, key.saddr);
		if (!bucket)
			goto protpen_table_error;

		protpen_table_stats = bpf_map_lookup_elem(&rl_protpen_tst, &zero);
		protpen_table_hit = apply_protpen_table(bucket, protpen_table_config->ways, key.saddr,
				config, now, &prior_tat);
		if (protpen_table_hit != PROTPEN_TABLE_MISS)
			goto protected_result;

		if (entry) {
			if ((entry->tat & ~RL_PROTPEN_TABLE_TAT_MARK) > now ||
					bpf_map_delete_elem(&rl_state, &key))
				goto protpen_table_error;
			entry = NULL;
		}
	}

	if (!entry && auth->enabled) {
		__u64 *expires = bpf_map_lookup_elem(&rl_auth, &key.saddr);
		if (!expires || *expires <= now) {
			if (auth_stats)
				auth_stats->new_key_rejected++;
			record_target_event(target, now, 0, 0, queue_id, RL_AUDIT_AUTH_DROP, 0);
			record_target_result(target, LIMIT_RATE_DROP);
			STATS_INC(global, queue, dropped);
			goto out;
		}
	}

	initial_tat = now + config->interval_ns;
	if (!entry && SKETCH_ACTIVE(config)) {
		__u64 allow_at;
		if (!sketch_estimate(config, &key, &prior_tat)) {
			STATS_INC(global, queue, sketch_fail_drop);
			record_target_event(target, now, 0, 0, queue_id, RL_AUDIT_SKETCH_FAIL, 0);
			record_target_result(target, LIMIT_SKETCH_FAIL);
			STATS_INC(global, queue, dropped);
			goto out;
		}

		if (prior_tat > now)
			STATS_INC(global, queue, sketch_inherited);
		allow_at = prior_tat > config->tolerance_ns ? prior_tat - config->tolerance_ns : 0;
		if (now < allow_at) {
			STATS_INC(global, queue, sketch_rate_drop);
			record_target_event(target, now, prior_tat, 0, queue_id, RL_AUDIT_SKETCH_DROP, 0);
			record_target_result(target, LIMIT_RATE_DROP);
			STATS_INC(global, queue, dropped);
			goto out;
		}

		initial_tat = (prior_tat > now ? prior_tat : now) + config->interval_ns;
		if (!sketch_reserve(config, &key, initial_tat)) {
			STATS_INC(global, queue, sketch_fail_drop);
			record_target_event(target, now, prior_tat, 0, queue_id, RL_AUDIT_SKETCH_FAIL, 0);
			record_target_result(target, LIMIT_SKETCH_FAIL);
			STATS_INC(global, queue, dropped);
			goto out;
		}
	}

	if (TABLE_ACTIVE(protpen_table_config) && !entry) {
		if (!bucket)
			goto protpen_table_error;
		if (protpen_table_stats)
			protpen_table_stats->cold_miss_attempts++;

		if (__sync_val_compare_and_swap(&bucket->migration_guard, 0, 1)) {
			// A promotion may have completed while this packet was waiting.
			protpen_table_hit = apply_protpen_table(bucket, protpen_table_config->ways, key.saddr,
					config, now, &prior_tat);
			if (protpen_table_hit != PROTPEN_TABLE_MISS)
				goto protected_result;
			if (protpen_table_stats)
				protpen_table_stats->guard_busy_drop++;
			action = RL_AUDIT_PROTPEN_TABLE_GUARD_BUSY;
			goto protpen_table_failure;
		}

		guard_held = 1;
		protpen_table_hit = apply_protpen_table(bucket, protpen_table_config->ways, key.saddr,
				config, now, &prior_tat);
		if (protpen_table_hit != PROTPEN_TABLE_MISS)
			goto protected_result;

		entry = bpf_map_lookup_elem(&rl_state, &key);
		if (entry && (entry->tat & RL_PROTPEN_TABLE_TAT_MARK)) {
			if ((entry->tat & ~RL_PROTPEN_TABLE_TAT_MARK) > now ||
					bpf_map_delete_elem(&rl_state, &key))
				goto protpen_table_error;
			entry = NULL;
		}
	}

	if (!entry || entry->created_ns == 0) {
		result = initialize_entry(&key, &entry, now, initial_tat, global, queue, &inserted);

		if (result >= 0) {
			if (inserted && auth && auth->enabled) {
				if (bpf_map_delete_elem(&rl_auth, &key.saddr) == 0 && auth_stats)
					auth_stats->permission_consumed++;
			}

			record_target_event(target, now, prior_tat, now, queue_id,
					SKETCH_ACTIVE(config) ? RL_AUDIT_SKETCH_INITIALIZE : RL_AUDIT_INITIALIZE,
					inserted);
			record_target_initialization(target, now, queue_id, inserted);
			record_target_result(target, LIMIT_PASS);
			STATS_INC(global, queue, passed);
			verdict = result;
			goto out;
		}

		if (!entry) {
			record_target_event(target, now, 0, 0, queue_id, RL_AUDIT_INSERT_FAIL, 0);
			record_target_result(target, LIMIT_RATE_DROP);
			STATS_INC(global, queue, dropped);
			goto out;
		}
	}

	result = apply_gcra(entry, &key, config, now, &prior_tat);
	if (TABLE_VARIANT && result == LIMIT_PROTECTED) {
		if (!TABLE_ACTIVE(protpen_table_config))
			goto protpen_table_error;
		if (!bucket)
			bucket = protpen_table_bucket(protpen_table_config, key.saddr);
		if (!bucket)
			goto protpen_table_error;
		if (!protpen_table_stats)
			protpen_table_stats = bpf_map_lookup_elem(&rl_protpen_tst, &zero);

		protpen_table_hit = apply_protpen_table(bucket, protpen_table_config->ways, key.saddr,
				config, now, &prior_tat);
		if (protpen_table_hit == PROTPEN_TABLE_MISS)
			goto protpen_table_error;
		goto protected_result;
	}

	created_ns = entry->created_ns;
	action = result == LIMIT_SKETCH_FAIL ? RL_AUDIT_SKETCH_FAIL : result;
	if (result == LIMIT_RATE_DROP && TABLE_ACTIVE(protpen_table_config)) {
		struct rl_entry *current;
		enum protpen_table_promotion_result promoted;

		if (!bucket)
			bucket = protpen_table_bucket(protpen_table_config, key.saddr);
		if (!bucket)
			goto protpen_table_error;
		if (!protpen_table_stats)
			protpen_table_stats = bpf_map_lookup_elem(&rl_protpen_tst, &zero);

		if (!guard_held) {
			if (__sync_val_compare_and_swap(&bucket->migration_guard, 0, 1)) {
				if (protpen_table_stats)
					protpen_table_stats->promotion_busy++;
				action = RL_AUDIT_PROTPEN_TABLE_BUSY;
				goto ordinary_result;
			}
			guard_held = 1;
		}

		// Hide that entry is non-null so clang keeps the null check on current. Without it,
		// the verifier still treats the spilled copy of current as possibly null.
		barrier_var(entry);
		current = bpf_map_lookup_elem(&rl_state, &key);
		if (!current || current != entry) {
			if (protpen_table_stats)
				protpen_table_stats->errors++;
			action = RL_AUDIT_PROTPEN_TABLE_ERROR;
			goto ordinary_result;
		}

		promoted = promote_protpen_table(bucket, protpen_table_config->ways, key.saddr, current,
				now);

		if (promoted == PROTPEN_TABLE_PROMOTION_OK || promoted == PROTPEN_TABLE_PROMOTION_REUSED) {
			if (bpf_map_delete_elem(&rl_state, &key) && protpen_table_stats)
				protpen_table_stats->errors++;
			if (protpen_table_stats) {
				protpen_table_stats->promotions++;
				if (promoted == PROTPEN_TABLE_PROMOTION_REUSED)
					protpen_table_stats->reused_recovered++;
			}
			action = RL_AUDIT_PROTPEN_TABLE_PROMOTE;
		} else if (promoted == PROTPEN_TABLE_PROMOTION_FULL) {
			if (protpen_table_stats)
				protpen_table_stats->promotion_full++;
			action = RL_AUDIT_PROTPEN_TABLE_FULL;
		} else {
			if (protpen_table_stats)
				protpen_table_stats->promotion_busy++;
			action = RL_AUDIT_PROTPEN_TABLE_BUSY;
		}
	}

ordinary_result:
	record_target_event(target, now, prior_tat, created_ns, queue_id, action, 0);
	if (result == LIMIT_PASS) {
		record_target_result(target, LIMIT_PASS);
		STATS_INC(global, queue, passed);
		verdict = XDP_PASS;
		goto out;
	}

	if (result == LIMIT_CONTENTION_DROP)
		STATS_INC(global, queue, contention_drop);
	if (result == LIMIT_SKETCH_FAIL)
		STATS_INC(global, queue, sketch_fail_drop);
	record_target_result(target, result);
	STATS_INC(global, queue, dropped);
	goto out;

protected_result:
	if (protpen_table_hit == PROTPEN_TABLE_PASS) {
		if (protpen_table_stats)
			protpen_table_stats->protected_pass++;
		verdict = XDP_PASS;
		STATS_INC(global, queue, passed);
		action = RL_AUDIT_PROTPEN_TABLE_PASS;
		result = LIMIT_PASS;
	} else {
		if (protpen_table_stats)
			protpen_table_stats->protected_drop++;
		STATS_INC(global, queue, dropped);
		action = RL_AUDIT_PROTPEN_TABLE_DROP;
		result = LIMIT_RATE_DROP;
	}

	record_target_event(target, now, prior_tat, 0, queue_id, action, 0);
	record_target_result(target, result);
	goto out;

protpen_table_error:
	if (!protpen_table_stats)
		protpen_table_stats = bpf_map_lookup_elem(&rl_protpen_tst, &zero);
	if (protpen_table_stats)
		protpen_table_stats->errors++;
	action = RL_AUDIT_PROTPEN_TABLE_ERROR;

protpen_table_failure:
	record_target_event(target, now, 0, 0, queue_id, action, 0);
	record_target_result(target, LIMIT_RATE_DROP);
	STATS_INC(global, queue, dropped);

out:
	if (inflight)
		__sync_val_compare_and_swap(inflight, 1, 0);
	if (guard_held)
		__sync_val_compare_and_swap(&bucket->migration_guard, 1, 0);

	{
		struct rl_client_observations *clients = bpf_map_lookup_elem(&rl_client_obs, &zero);

		if (clients) {
#pragma unroll
			for (int i = 0; i < RL_CLIENT_SLOTS; i++) {
				struct rl_client_observation *client = &clients->slots[i];
				if (!client->source)
					break;
				if (client->source == key.saddr) {
					if (verdict == XDP_PASS)
						__sync_fetch_and_add(&client->passed, 1);
					else
						__sync_fetch_and_add(&client->dropped, 1);
					break;
				}
			}
		}
	}
	return verdict;
}

char LICENSE[] SEC("license") = "GPL";
