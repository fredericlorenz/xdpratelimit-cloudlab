// SPDX-License-Identifier: GPL-2.0
#ifndef CLI_INTERNAL_H
#define CLI_INTERNAL_H

#include "trafficgen.h"

#define MAX_SOURCE_KEYS 10223615U

void usage(const char *program);

int parse_ipv4(const char *text, uint32_t *address_be);

int parse_options(int argc, char **argv, struct tg_options *opts);

int write_attack_summary(const struct tg_options *opts, const struct attack_result *result);
int write_workload_summary(const struct tg_options *opts,
			   const struct workload_result *result,
			   const struct flow_tuple *tuples,
			   size_t num_tuples);

int write_timing_summary(const struct tg_options *opts, const struct timing_result *result);

void print_tuple(uint32_t index, const struct flow_tuple *tuple);

struct flow_tuple target_tuple(const struct tg_options *opts, const struct rss_config *rss);

int run_timing_profile(struct tg_options *opts, const struct rss_config *rss);

#endif
