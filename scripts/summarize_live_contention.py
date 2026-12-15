#!/usr/bin/env python3
"""Summarize paired sketch-off/on live contention trials at comparable RX rates."""

import argparse
from collections import defaultdict
import json
import statistics
from pathlib import Path


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("results", type=Path)
    parser.add_argument("--maximum-rate-difference", type=float, default=0.1)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)

    groups = defaultdict(dict)
    invalid = []
    for path in args.results.glob("*/verification.json"):
        report = json.loads(path.read_text(encoding="utf-8"))
        if "condition" not in report:
            continue
        if not report.get("valid"):
            invalid.append(str(path.parent))
            continue

        condition = report["condition"]
        key = (
            condition["queue_count"],
            condition["flows"],
            condition["requested_rate_pps"],
            condition["seed"],
            condition["packets"],
            condition["limiter_rate_pps"],
            condition["limiter_burst"],
        )
        groups[key][condition["sketch_enabled"]] = report

    pairs = []
    for key, values in sorted(groups.items()):
        if set(values) != {False, True}:
            invalid.append(f"unpaired condition {key}")
            continue
        off, on = values[False], values[True]
        denominator = max(off["received_rate_pps"], on["received_rate_pps"], 1)
        rate_difference = abs(off["received_rate_pps"] - on["received_rate_pps"]) / denominator
        if rate_difference > args.maximum_rate_difference:
            invalid.append(f"non-comparable received rates for {key}")
            continue

        pairs.append(
            {
                "condition": {
                    "queue_count": key[0],
                    "flows": key[1],
                    "requested_rate_pps": key[2],
                    "seed": key[3],
                    "packets": key[4],
                    "limiter_rate_pps": key[5],
                    "limiter_burst": key[6],
                },
                "received_rate_difference_fraction": rate_difference,
                "off_received_rate_pps": off["received_rate_pps"],
                "on_received_rate_pps": on["received_rate_pps"],
                "on_busy_drop_fraction": (on["sketch_busy_drop"] / on["xdp_received_packets"]),
                "busy_drop_delta": on["sketch_busy_drop"] - off["sketch_busy_drop"],
                "ordinary_drop_delta": (
                    on["ordinary_limiter_drops"] - off["ordinary_limiter_drops"]
                ),
                "contention_drop_delta": (
                    on["state_contention_drop"] - off["state_contention_drop"]
                ),
            }
        )

    grouped = defaultdict(list)
    for pair in pairs:
        condition = pair["condition"]
        key = (
            condition["queue_count"],
            condition["flows"],
            condition["requested_rate_pps"],
            condition["packets"],
            condition["limiter_rate_pps"],
            condition["limiter_burst"],
        )
        grouped[key].append(pair)

    variation = []
    for key, repetitions in sorted(grouped.items()):
        busy = [pair["busy_drop_delta"] for pair in repetitions]
        fractions = [pair["on_busy_drop_fraction"] for pair in repetitions]
        variation.append(
            {
                "condition": {
                    "queue_count": key[0],
                    "flows": key[1],
                    "requested_rate_pps": key[2],
                    "packets": key[3],
                    "limiter_rate_pps": key[4],
                    "limiter_burst": key[5],
                },
                "repetitions": len(repetitions),
                "seeds": sorted(pair["condition"]["seed"] for pair in repetitions),
                "busy_drop_delta": {
                    "median": statistics.median(busy),
                    "minimum": min(busy),
                    "maximum": max(busy),
                },
                "on_busy_drop_fraction": {
                    "median": statistics.median(fractions),
                    "minimum": min(fractions),
                    "maximum": max(fractions),
                },
            }
        )

    report = {
        "valid": bool(pairs) and not invalid,
        "failures": invalid,
        "pairs": pairs,
        "variation_by_condition": variation,
    }
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return 0 if report["valid"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
