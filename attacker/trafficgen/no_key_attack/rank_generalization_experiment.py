#!/usr/bin/env python3
"""Compare disjoint rank-predicted source sets with random-port controls."""

import argparse
import json
import random
import sys
from pathlib import Path

from no_key_attack.network_oracle import ChaffTuple, NetworkOracle, failure_message
from no_key_attack.oracle_profile import (
    add_profile_options,
    resolve_oracle_settings,
    settings_document,
)
from no_key_attack.rank_generalization import fit_source_projection, select_holdout


def parser():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--rank-result", type=Path, required=True)
    cli.add_argument("--source-network", default="10.100.0.0/16")
    cli.add_argument("--count", type=int, action="append", required=True)
    cli.add_argument("--holdout-seed", type=int, action="append", required=True)
    cli.add_argument("--repeats", type=int, default=20)
    cli.add_argument("--seed", type=int, default=1)
    cli.add_argument("--interface")
    cli.add_argument("--source")
    cli.add_argument("--source-port", type=int)
    cli.add_argument("--destination")
    cli.add_argument("--destination-port", type=int)
    cli.add_argument("--chaff-port", type=int)
    cli.add_argument("--flush-network")
    cli.add_argument("--flush-keys", type=int)
    add_profile_options(cli)
    cli.add_argument("--output", type=Path, required=True)
    return cli


def validate_arguments(args):
    if args.repeats < 1:
        raise ValueError("repeat count must be positive")
    if any(count < 1 for count in args.count):
        raise ValueError("source counts must be positive")
    if len(args.count) != len(set(args.count)):
        raise ValueError("source counts must be distinct")
    if len(args.holdout_seed) != len(set(args.holdout_seed)):
        raise ValueError("holdout seeds must be distinct")
    if args.output.exists():
        raise ValueError("output path already exists")


def load_rank_model(path, source_network, destination):
    result = json.loads(path.read_text(encoding="utf-8"))
    if result.get("status") != "complete" or not result.get("selected_set"):
        raise ValueError("rank result lacks a completed selected set")

    return fit_source_projection(result["selected_set"], source_network, destination)


def build_holdouts(model, counts, seeds):
    excluded = set()
    holdouts = []
    schedules = []

    for count in counts:
        for seed in seeds:
            predicted, controls = select_holdout(model, count, seed, excluded)
            sources = {item["source"] for item in predicted}
            excluded.update(sources)
            holdouts.append(
                {
                    "count": count,
                    "seed": seed,
                    "sources": sorted(sources),
                    "predicted": predicted,
                    "controls": controls,
                }
            )

            for kind, tuples in (("predicted", predicted), ("control", controls)):
                name = f"{kind}-{count}-{seed}"
                schedules.append(
                    {
                        "count": count,
                        "seed": seed,
                        "kind": kind,
                        "name": name,
                        "flows": [ChaffTuple(**item) for item in tuples],
                    }
                )

    return holdouts, schedules


def new_result(args, settings, model, holdouts, schedules):
    return {
        "schema_version": 1,
        "method": "rank-generalization-holdout-comparison",
        "status": "running",
        "error": None,
        "model": model,
        "holdouts": holdouts,
        "counts": args.count,
        "holdout_seeds": args.holdout_seed,
        "repeats": args.repeats,
        "seed": args.seed,
        "oracle_settings": settings_document(settings),
        "schedules": [
            {
                "count": schedule["count"],
                "seed": schedule["seed"],
                "kind": schedule["kind"],
                "name": schedule["name"],
                "keys": len(schedule["flows"]),
                "packets": len(schedule["flows"]) * settings.chaff_packets_per_key,
            }
            for schedule in schedules
        ],
        "trials": [],
    }


def run_comparison(args, oracle, schedules, result):
    rng = random.Random(args.seed)

    for block in range(1, args.repeats + 1):
        order = list(range(len(schedules)))
        rng.shuffle(order)

        for index in order:
            schedule = schedules[index]
            admitted = bool(oracle.trial(schedule["flows"], schedule["name"]))
            oracle_trial = oracle.trials[-1]
            result["trials"].append(
                {
                    "block": block,
                    "count": schedule["count"],
                    "seed": schedule["seed"],
                    "kind": schedule["kind"],
                    "name": schedule["name"],
                    "admitted": admitted,
                    "retry_elapsed_ms": oracle_trial["retry_elapsed_ms"],
                }
            )

        predicted = sum(row["admitted"] for row in result["trials"] if row["kind"] == "predicted")
        controls = sum(row["admitted"] for row in result["trials"] if row["kind"] == "control")
        print(
            f"block {block}/{args.repeats}: predicted={predicted}, control={controls}",
            flush=True,
        )

    result["status"] = "complete"


def write_result(path, result):
    with path.open("x", encoding="utf-8") as target:
        json.dump(result, target, indent=2)
        target.write("\n")


def main(argv=None):
    cli = parser()
    args = cli.parse_args(argv)

    try:
        validate_arguments(args)
        settings = resolve_oracle_settings(args, defaults={"seed": args.seed})
        model = load_rank_model(args.rank_result, args.source_network, settings.destination)
        holdouts, schedules = build_holdouts(model, args.count, args.holdout_seed)
    except (OSError, KeyError, ValueError, json.JSONDecodeError) as error:
        cli.error(str(error))

    result = new_result(args, settings, model, holdouts, schedules)
    oracle = None

    try:
        oracle = NetworkOracle(settings)
        run_comparison(args, oracle, schedules, result)
    except Exception as error:
        result["status"] = "failed"
        result["error"] = failure_message(error)
    finally:
        if oracle is not None:
            result["packets_sent"] = oracle.sent_packets
            result["oracle_trials"] = len(oracle.trials)
            result["flush_sources_used"] = oracle.flush_cursor - 1
            oracle.close()

        write_result(args.output, result)

    if result["error"]:
        print(f"rank generalization failed: {result['error']}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
