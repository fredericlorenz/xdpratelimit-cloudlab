#!/usr/bin/env python3
"""Replay a ranked eviction set without flushes from controlled starting states."""

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

from no_key_attack.candidate_pool import source_pool
from no_key_attack.network_oracle import NetworkOracle, failure_message
from no_key_attack.oracle_profile import (
    add_profile_options,
    resolve_oracle_settings,
    settings_document,
)
from no_key_attack.replay_schedule import replay_cycles

# Both states fill the map with fresh flush sources. Single packets leave them unreferenced.
START_STATES = {"flush": None, "single-packet-flush": 1}


def parser():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--rank-result", type=Path, required=True)
    cli.add_argument("--source-file", type=Path, required=True)
    cli.add_argument("--output", type=Path, required=True)
    cli.add_argument("--cycles", type=int, default=1000)
    cli.add_argument("--start-state", action="append", choices=sorted(START_STATES))
    cli.add_argument(
        "--extra-keys",
        type=int,
        action="append",
        help="next-ranked sources added to the selected set",
    )
    cli.add_argument("--interface")
    cli.add_argument("--flush-network")
    cli.add_argument("--flush-keys", type=int)
    add_profile_options(cli)
    return cli


def validate_arguments(args):
    args.start_state = args.start_state or ["flush"]
    args.extra_keys = args.extra_keys or [0]

    if args.cycles < 1:
        raise ValueError("cycles must be positive")
    if len(set(args.start_state)) != len(args.start_state):
        raise ValueError("start states must be distinct")
    if any(extra < 0 for extra in args.extra_keys):
        raise ValueError("extra key counts must not be negative")
    if len(set(args.extra_keys)) != len(args.extra_keys):
        raise ValueError("extra key counts must be distinct")
    if args.output.exists():
        raise ValueError("output path already exists")


def ranked_sets(rank, pool, extra_counts):
    """Return the selected set followed by the next-ranked candidates for each margin."""
    selected = rank.get("selected_indices")
    if rank.get("status") != "complete" or not selected:
        raise ValueError("rank result lacks a completed selected set")
    if [asdict(pool[index]) for index in selected] != rank["selected_set"]:
        raise ValueError("source file does not match the ranked selection")

    chosen = set(selected)
    remaining = [item["index"] for item in rank["scores"] if item["index"] not in chosen]
    if max(extra_counts) > len(remaining):
        raise ValueError("not enough ranked candidates for the requested margin")

    return {
        extra: [pool[index] for index in selected + remaining[:extra]] for extra in extra_counts
    }


def load_configuration(args):
    rank = json.loads(args.rank_result.read_text(encoding="utf-8"))
    source = json.loads(args.source_file.read_text(encoding="utf-8"))
    pool, config = source_pool(source)
    sets = ranked_sets(rank, pool, args.extra_keys)

    target_fields = ("source", "destination", "source_port", "destination_port", "chaff_port")
    settings = resolve_oracle_settings(
        args,
        defaults={"seed": 317},
        source_target={field: config[field] for field in target_fields},
    )
    return sets, settings


def replay_set(oracle, flows, start_state, cycles):
    packets_per_key = oracle.settings.chaff_packets_per_key
    sequence = [flow for flow in flows for _ in range(packets_per_key)]
    run = {
        "start_state": start_state,
        "unique_sources": len(flows),
        "chaff_packets_per_cycle": len(sequence),
        "requested_cycles": cycles,
        "admissions": [],
        "cycle_elapsed_ms": [],
    }

    replay_cycles(
        oracle,
        sequence,
        run,
        prepare=lambda: oracle.flush(START_STATES[start_state]),
        stop_on_miss=False,
    )

    run["executed_cycles"] = len(run["admissions"])
    run["admitted"] = sum(run["admissions"])
    run["missed_cycles"] = [
        number for number, admitted in enumerate(run["admissions"], 1) if not admitted
    ]
    return run


def run_replays(oracle, sets, start_states, cycles, result):
    for extra, flows in sets.items():
        for start_state in start_states:
            run = replay_set(oracle, flows, start_state, cycles)
            run["extra_keys"] = extra
            result["runs"].append(run)
            print(
                f"{len(flows)} sources from {start_state}: "
                f"{run['admitted']}/{run['executed_cycles']} admitted",
                flush=True,
            )

    complete = all(run["status"] == "complete" for run in result["runs"])
    result["status"] = "complete" if complete else "failed"


def write_result(path, result):
    with path.open("x", encoding="utf-8") as target:
        json.dump(result, target, indent=2)
        target.write("\n")


def main(argv=None):
    cli = parser()
    args = cli.parse_args(argv)

    try:
        validate_arguments(args)
        sets, settings = load_configuration(args)
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as error:
        cli.error(str(error))

    result = {
        "schema_version": 1,
        "method": "ranked-set-replay",
        "rank_result": str(args.rank_result),
        "oracle_settings": settings_document(settings),
        "start_states": args.start_state,
        "extra_keys": args.extra_keys,
        "runs": [],
        "status": "running",
        "error": None,
    }
    oracle = None

    try:
        oracle = NetworkOracle(settings)
        run_replays(oracle, sets, args.start_state, args.cycles, result)
    except Exception as error:
        result["status"] = "failed"
        result["error"] = failure_message(error)
        print(f"ranked replay failed: {result['error']}", file=sys.stderr, flush=True)
    finally:
        if oracle is not None:
            result["total_packets_sent"] = oracle.sent_packets
            oracle.close()

        write_result(args.output, result)

    return 0 if result["status"] == "complete" else 1


if __name__ == "__main__":
    raise SystemExit(main())
