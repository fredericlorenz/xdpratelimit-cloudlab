#!/usr/bin/env python3
"""Find the shortest evicting set of fresh active-class sources and replay it without flushes."""

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

from no_key_attack.class_transfer import class_flows, load_model
from no_key_attack.model_learning import observed_call
from no_key_attack.network_oracle import NetworkOracle, failure_message
from no_key_attack.oracle_profile import (
    add_profile_options,
    resolve_oracle_settings,
    settings_document,
)
from no_key_attack.rank_replay import START_STATES, run_replays
from no_key_attack.rank_search import adaptive_prefix


def parser():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--model", type=Path, required=True)
    cli.add_argument("--output", type=Path, required=True)
    cli.add_argument("--keys", type=int, help="fresh sources searched (default: as the model)")
    cli.add_argument("--cycles", type=int, default=1000)
    cli.add_argument("--start-state", action="append", choices=sorted(START_STATES))
    cli.add_argument(
        "--extra-keys",
        type=int,
        action="append",
        help="further class sources added to the minimal set",
    )
    cli.add_argument("--seed", type=int, default=1)
    cli.add_argument("--interface")
    cli.add_argument("--flush-network")
    cli.add_argument("--flush-keys", type=int)
    add_profile_options(cli)
    return cli


def validate_arguments(args):
    args.start_state = args.start_state or ["flush"]
    args.extra_keys = args.extra_keys or [0]

    if (args.keys is not None and args.keys < 1) or args.cycles < 1:
        raise ValueError("keys and cycles must be positive")
    if len(set(args.start_state)) != len(args.start_state):
        raise ValueError("start states must be distinct")
    if any(extra < 0 for extra in args.extra_keys):
        raise ValueError("extra key counts must not be negative")
    if len(set(args.extra_keys)) != len(args.extra_keys):
        raise ValueError("extra key counts must be distinct")
    if args.output.exists():
        raise ValueError("output path already exists")


def active_flows(model, keys, seed):
    if model.get("active_class") is None:
        raise ValueError("class model lacks its active class")
    if keys is None:
        keys = len(model["holdout_sources"])
    return class_flows(model, keys, seed)[model["active_class"]]


def prefix_evicts(oracle, flows, size, search):
    """Accept a prefix with rank's criteria: 10 of 12 isolated trials and 50 back-to-back cycles."""
    tested = flows[:size]
    isolated = [
        bool(observed_call(oracle, oracle.trial, tested, f"minimal-{size}")) for _ in range(12)
    ]
    row = {"size": size, "isolated_admissions": isolated, "steady_state_admissions": []}
    search.append(row)

    if sum(isolated) >= 10:
        row["steady_state_admissions"] = observed_call(
            oracle,
            lambda chosen, label: oracle.cycle(chosen, 50, label),
            tested,
            f"minimal-steady-{size}",
        )

    steady = row["steady_state_admissions"]
    print(f"minimal {size}: {sum(isolated)}/12 isolated, {sum(steady)}/50 steady", flush=True)
    return len(steady) == 50 and all(steady)


def minimal_sets(oracle, flows, extra_counts, result):
    size, bounds = adaptive_prefix(
        1, len(flows), lambda size: prefix_evicts(oracle, flows, size, result["search"])
    )
    result["search_bounds"] = bounds
    result["minimal_size"] = size
    result["minimal_set"] = [asdict(flow) for flow in flows[:size]]

    if size + max(extra_counts) > len(flows):
        raise ValueError("not enough class sources for the requested margin")
    return {extra: flows[: size + extra] for extra in extra_counts}


def write_result(path, result):
    with path.open("x", encoding="utf-8") as target:
        json.dump(result, target, indent=2)
        target.write("\n")


def main(argv=None):
    cli = parser()
    args = cli.parse_args(argv)

    try:
        validate_arguments(args)
        model = load_model(args.model)
        flows = active_flows(model, args.keys, args.seed)
        settings = resolve_oracle_settings(args, defaults={"seed": args.seed})
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as error:
        cli.error(str(error))

    result = {
        "schema_version": 1,
        "method": "class-model-minimal-set",
        "model": str(args.model),
        "active_class": model["active_class"],
        "searched_keys": len(flows),
        "oracle_settings": settings_document(settings),
        "start_states": args.start_state,
        "extra_keys": args.extra_keys,
        "search": [],
        "runs": [],
        "status": "running",
        "error": None,
    }
    oracle = None

    try:
        oracle = NetworkOracle(settings)
        sets = minimal_sets(oracle, flows, args.extra_keys, result)
        run_replays(oracle, sets, args.start_state, args.cycles, result)
    except Exception as error:
        result["status"] = "failed"
        result["error"] = failure_message(error)
        print(f"minimal class set failed: {result['error']}", file=sys.stderr, flush=True)
    finally:
        if oracle is not None:
            result["total_packets_sent"] = oracle.sent_packets
            oracle.close()

        write_result(args.output, result)

    return 0 if result["status"] == "complete" else 1


if __name__ == "__main__":
    raise SystemExit(main())
