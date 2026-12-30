#!/usr/bin/env python3
"""Replay a saved packet schedule through the admission oracle."""

import argparse
import json
import sys
import time
from pathlib import Path

from no_key_attack.network_oracle import (
    ChaffTuple,
    NetworkOracle,
    OracleError,
    failure_message,
)
from no_key_attack.oracle_profile import (
    add_profile_options,
    resolve_oracle_settings,
    settings_document,
)


def parser():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--sequence-file", type=Path, required=True)
    cli.add_argument("--output", type=Path, required=True)
    cli.add_argument("--cycles", type=int, default=100)
    cli.add_argument(
        "--prefix-sizes",
        help="ascending candidate counts to test, for example 16,24,32",
    )
    cli.add_argument("--measure-timing", action="store_true")
    cli.add_argument("--interface")
    cli.add_argument("--source")
    cli.add_argument("--source-port", type=int)
    cli.add_argument("--destination")
    cli.add_argument("--destination-port", type=int)
    cli.add_argument("--chaff-port", type=int)
    cli.add_argument("--flush-network")
    cli.add_argument("--flush-keys", type=int)
    cli.add_argument("--seed", type=int)
    add_profile_options(cli)
    return cli


def validate_arguments(args):
    if args.cycles < 1:
        raise ValueError("cycles must be positive")
    if args.output.exists():
        raise ValueError("output path already exists")


def parse_prefix_sizes(value):
    if value is None:
        return None

    try:
        sizes = [int(part) for part in value.split(",")]
    except ValueError as error:
        raise ValueError("prefix sizes must be comma-separated integers") from error

    if not sizes or any(size < 1 for size in sizes):
        raise ValueError("prefix sizes must be positive")
    if sizes != sorted(set(sizes)):
        raise ValueError("prefix sizes must be unique and ascending")
    return sizes


def load_schedule(path):
    document = json.loads(path.read_text(encoding="utf-8"))
    if (
        document.get("schema_version") != 1
        or not isinstance(document.get("name"), str)
        or not document["name"]
        or not isinstance(document.get("packet_sequence"), list)
        or not document["packet_sequence"]
    ):
        raise ValueError("packet schedule is incomplete or invalid")

    try:
        sequence = [ChaffTuple(**item) for item in document["packet_sequence"]]
    except (TypeError, KeyError) as error:
        raise ValueError(f"packet schedule contains an invalid tuple: {error}") from error

    return document, sequence


def new_result(document, sequence, settings, cycles, measure_timing):
    result = {
        "schema_version": 1,
        "method": "saved-schedule-replay",
        "schedule": document["name"],
        "target": {
            "source": settings.source,
            "source_port": settings.source_port,
            "destination": settings.destination,
            "destination_port": settings.destination_port,
        },
        "oracle_settings": settings_document(settings),
        "unique_sources": len({flow.source for flow in sequence}),
        "chaff_packets_per_cycle": len(sequence),
        "requested_cycles": cycles,
        "admissions": [],
        "cycle_elapsed_ms": [],
        "status": "running",
        "error": None,
    }
    if measure_timing:
        result["timing_samples"] = []

    return result


def ordered_sources(sequence):
    sources = []
    observed = set()

    for flow in sequence:
        if flow.source not in observed:
            observed.add(flow.source)
            sources.append(flow.source)

    return sources


def source_prefix(sequence, sources):
    included = set(sources)
    return [flow for flow in sequence if flow.source in included]


def replay_cycles(oracle, sequence, result, measure_timing=False, prepare=None, stop_on_miss=True):
    """Replay without flushes between admitted cycles.

    A run without stop_on_miss records missed cycles and is complete once every cycle ran. A
    normal flush after each miss evicts the target's blocked entry, so the next cycle starts at
    once instead of after a full refill.
    """
    (prepare or oracle.flush)()
    first_admitted = None
    phase = 1

    for cycle in range(result["requested_cycles"]):
        if cycle and first_admitted is None:
            oracle.flush()
        started, phase = oracle.target_blocked(1, phase, first_admitted)
        chaff_started = time.monotonic_ns()
        oracle.send_chaff(sequence)
        chaff_finished = time.monotonic_ns()

        if oracle.settings.settle_ms:
            time.sleep(oracle.settings.settle_ms / 1000)
        admitted, retry_started = oracle.target_probe(1, phase, oracle.settings.timeout_ms)
        phase += 1

        elapsed_ms = (retry_started - started) / 1_000_000
        result["admissions"].append(admitted)
        result["cycle_elapsed_ms"].append(round(elapsed_ms, 3))
        if measure_timing:
            result["timing_samples"].append(
                {
                    "pre_chaff_ms": round((chaff_started - started) / 1_000_000, 3),
                    "chaff_send_ms": round((chaff_finished - chaff_started) / 1_000_000, 3),
                    "post_chaff_to_retry_ms": round(
                        (retry_started - chaff_finished) / 1_000_000, 3
                    ),
                    "deadline_margin_ms": round(oracle.settings.deadline_ms - elapsed_ms, 3),
                }
            )

        if elapsed_ms >= oracle.settings.deadline_ms:
            raise OracleError("cycle exceeded recovery deadline")
        if admitted:
            first_admitted = retry_started
        elif stop_on_miss:
            break
        else:
            first_admitted = None

    executed = len(result["admissions"]) == result["requested_cycles"]
    complete = executed and (all(result["admissions"]) or not stop_on_miss)
    result["status"] = "complete" if complete else "failed"


def search_prefixes(oracle, sequence, result, prefix_sizes, measure_timing=False):
    """Replay growing prefixes of the schedule's sources until one admits every cycle."""
    sources = ordered_sources(sequence)
    if prefix_sizes[-1] > len(sources):
        raise ValueError("a prefix size exceeds the schedule source count")

    result["prefix_sizes"] = prefix_sizes
    result["prefix_attempts"] = []
    result["selected_prefix_size"] = None

    for size in prefix_sizes:
        prefix = source_prefix(sequence, sources[:size])
        attempt = new_result(
            {"name": result["schedule"]},
            prefix,
            oracle.settings,
            result["requested_cycles"],
            measure_timing,
        )
        replay_cycles(oracle, prefix, attempt, measure_timing)

        result["prefix_attempts"].append(
            {
                "candidate_count": size,
                "chaff_packets_per_cycle": len(prefix),
                "admissions": attempt["admissions"],
                "cycle_elapsed_ms": attempt["cycle_elapsed_ms"],
                "status": attempt["status"],
                **({"timing_samples": attempt["timing_samples"]} if measure_timing else {}),
            }
        )

        # The top-level fields describe the last attempt
        result["unique_sources"] = attempt["unique_sources"]
        result["chaff_packets_per_cycle"] = len(prefix)
        result["admissions"] = attempt["admissions"]
        result["cycle_elapsed_ms"] = attempt["cycle_elapsed_ms"]
        if measure_timing:
            result["timing_samples"] = attempt["timing_samples"]

        if attempt["status"] == "complete":
            result["selected_prefix_size"] = size
            result["status"] = "complete"
            return

    result["status"] = "failed"


def main(argv=None):
    cli = parser()
    args = cli.parse_args(argv)
    try:
        validate_arguments(args)
        prefix_sizes = parse_prefix_sizes(args.prefix_sizes)
        document, sequence = load_schedule(args.sequence_file)
        settings = resolve_oracle_settings(args, defaults={"seed": 317})
    except (OSError, ValueError, json.JSONDecodeError) as error:
        cli.error(str(error))

    result = new_result(document, sequence, settings, args.cycles, args.measure_timing)
    oracle = None
    try:
        oracle = NetworkOracle(settings)
        if prefix_sizes is None:
            replay_cycles(oracle, sequence, result, args.measure_timing)
        else:
            search_prefixes(oracle, sequence, result, prefix_sizes, args.measure_timing)
    except Exception as error:
        result["status"] = "failed"
        result["error"] = failure_message(error)
        print(f"schedule replay failed: {result['error']}", file=sys.stderr)
    finally:
        if oracle is not None:
            result["total_packets_sent"] = oracle.sent_packets
            oracle.close()
        args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")

    print(
        f"{result['schedule']}: {sum(result['admissions'])}/"
        f"{len(result['admissions'])} admitted, "
        f"{result['chaff_packets_per_cycle']} chaff packets/cycle"
    )
    return 0 if result["status"] == "complete" else 1


if __name__ == "__main__":
    raise SystemExit(main())
