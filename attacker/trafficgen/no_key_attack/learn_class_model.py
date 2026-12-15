#!/usr/bin/env python3
"""Infer and validate RSS equivalence classes through admission outcomes."""

import argparse
import ipaddress
import json
import sys
from pathlib import Path

from no_key_attack.candidate_pool import source_pool
from no_key_attack.class_model_experiment import ModelExperiment, new_result
from no_key_attack.model_learning import parse_counts, save_checkpoint
from no_key_attack.network_oracle import NetworkOracle, failure_message
from no_key_attack.oracle_profile import add_profile_options, resolve_oracle_settings


def parser():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--source-file", type=Path, required=True)
    cli.add_argument("--source-network", required=True)
    cli.add_argument("--output", type=Path, required=True)
    cli.add_argument("--model-output", type=Path, required=True)
    cli.add_argument("--schedule-output", type=Path, required=True)
    cli.add_argument("--seed", type=int, default=1)
    cli.add_argument("--first-checkpoints", default="200,250,300,350,400,450,500")
    cli.add_argument("--second-checkpoints", default="100,150,200,250,300")
    cli.add_argument("--batch-sizes", default="320,352,384")
    cli.add_argument("--fit-keys", default="128,144,160")
    cli.add_argument("--fit-attempts", type=int, default=20000)
    cli.add_argument("--min-support-fraction", type=float, default=0.68)
    cli.add_argument("--holdout-keys", type=int, default=160)
    cli.add_argument("--confirm-blocks", type=int, default=20)
    cli.add_argument("--replay-cycles", type=int, default=1000)
    cli.add_argument("--max-models-per-checkpoint", type=int, default=2)
    cli.add_argument("--early-abandon-checkpoint", type=int, default=150)
    cli.add_argument("--min-excluded-observations", type=float, default=25.0)
    cli.add_argument("--stability-window", type=int, default=50)
    cli.add_argument("--min-rank-stability", type=float, default=0.80)
    cli.add_argument("--interface")
    cli.add_argument("--flush-keys", type=int)
    cli.add_argument("--flush-network")
    add_profile_options(cli, timing=False)
    cli.set_defaults(max_online_packets=4_000_000)
    return cli


def validate_arguments(args):
    if args.fit_attempts < 1 or args.max_models_per_checkpoint < 1:
        raise ValueError("model search counts must be positive")
    if args.holdout_keys < 1 or args.replay_cycles < 1:
        raise ValueError("holdout and replay counts must be positive")
    if args.max_online_packets < 1:
        raise ValueError("online packet budget must be positive")
    if args.min_excluded_observations <= 0 or args.stability_window < 1:
        raise ValueError("stability thresholds must be positive")
    if args.confirm_blocks < 3:
        raise ValueError("model confirmation requires at least three blocks")

    if not 0 < args.min_rank_stability <= 1:
        raise ValueError("minimum rank stability must be in (0, 1]")
    if not 0 < args.min_support_fraction <= 1:
        raise ValueError("minimum support fraction must be in (0, 1]")
    if args.oracle_profile is None:
        raise ValueError("an oracle profile is required")
    output_paths = (args.output, args.model_output, args.schedule_output)
    if any(path.exists() for path in output_paths):
        raise ValueError("output path already exists")


def load_configuration(args):
    first_points = parse_counts(args.first_checkpoints)
    second_points = parse_counts(args.second_checkpoints)
    batch_sizes = parse_counts(args.batch_sizes)
    fit_sizes = parse_counts(args.fit_keys)
    source_document = json.loads(args.source_file.read_text(encoding="utf-8"))
    pool, source_config = source_pool(source_document)
    network = ipaddress.IPv4Network(args.source_network, strict=True)
    profile = json.loads(args.oracle_profile.read_text(encoding="utf-8"))

    return {
        "first_points": first_points,
        "second_points": second_points,
        "batch_sizes": batch_sizes,
        "fit_sizes": fit_sizes,
        "pool": pool,
        "network": network,
        "profile": profile,
        "source_config": source_config,
    }


def validate_configuration(args, inputs):
    second_points = inputs["second_points"]
    batch_sizes = inputs["batch_sizes"]
    fit_sizes = inputs["fit_sizes"]
    pool = inputs["pool"]
    network = inputs["network"]
    profile = inputs["profile"]

    if network.prefixlen != 16:
        raise ValueError("source network must be an IPv4 /16")
    if len(pool) < batch_sizes[-1]:
        raise ValueError("candidate pool is smaller than the largest batch")
    if batch_sizes[0] < fit_sizes[-1]:
        raise ValueError("fit size exceeds the smallest candidate batch")

    if second_points[0] < 50:
        raise ValueError("second-stage checkpoints must start at 50 or later")
    if args.early_abandon_checkpoint < second_points[0]:
        raise ValueError("early-abandon checkpoint precedes second-stage training")
    sources = {flow.source for flow in pool}
    if len(sources) != len(pool):
        raise ValueError("candidate source identities must be distinct")
    if any(ipaddress.IPv4Address(source) not in network for source in sources):
        raise ValueError("candidate source identities must belong to the source network")

    if profile.get("status") != "complete":
        raise ValueError("oracle profile is incomplete")


def resolve_settings(args, source_config):
    target_fields = ("source", "destination", "source_port", "destination_port", "chaff_port")
    return resolve_oracle_settings(
        args,
        defaults={"seed": args.seed},
        source_target={field: source_config[field] for field in target_fields},
    )


def main(argv=None):
    cli = parser()
    args = cli.parse_args(argv)
    try:
        validate_arguments(args)
        inputs = load_configuration(args)
        validate_configuration(args, inputs)
        inputs["settings"] = resolve_settings(args, inputs.pop("source_config"))
    except (OSError, KeyError, ValueError, json.JSONDecodeError) as error:
        cli.error(str(error))

    result = new_result(args, inputs)
    oracle = None
    try:
        oracle = NetworkOracle(inputs["settings"])
        oracle.retry_events = []
        ModelExperiment(args, inputs, result, oracle).run()
    except Exception as error:
        result["status"] = "failed"
        result["error"] = failure_message(error)
        print(f"model learner failed: {result['error']}", file=sys.stderr, flush=True)
    finally:
        if oracle is not None:
            result["packets_sent"] = oracle.sent_packets
            result["oracle_trials"] = len(oracle.trials)
            result["flush_sources_used"] = oracle.flush_cursor - 1
            result["oracle_retry_events"] = oracle.retry_events
            oracle.close()
        save_checkpoint(args.output, result)

    total = result.get("packets_sent", 0) + result["profile_packets"]
    print(
        f"{result['status']}: online={result.get('packets_sent', 0)}, "
        f"profile={result['profile_packets']}, total={total}"
    )
    return 0 if result["status"] == "validated" else 1


if __name__ == "__main__":
    raise SystemExit(main())
