#!/usr/bin/env python3
"""Estimate how well the RTT oracle ranks candidates over a WAN path.

The model assumes the path does not change the victim-side effect. It does not model how the path
spreads or compresses the chaff burst.
"""

import argparse
import glob
import hashlib
import json
import random
import statistics
import sys
from pathlib import Path

from analyze_wan_bursts import (
    SERVER_CORRECTION,
    load_client,
    oracle_deltas,
    probe_rtt,
    trial_cycle_ns,
)

AGGREGATES = ("mean", "median", "trimmed", "lower_quartile", "minimum")
BASELINES = ("waited", "pipelined", "none")

# Probes per trial of each layout. The current oracle sends a conditioning probe, a waited
# baseline and the loaded probe.
PROBES_PER_TRIAL = {"waited": 3, "pipelined": 2, "none": 1}

LIMITATIONS = [
    "WAN noise and the LAN queue effect were measured separately and added.",
    "Burst spreading or compression on the path is not modelled here.",
    "With --baseline none, slow path drift is not cancelled. Repeats are spread over the whole "
    "run, so drift adds noise to every candidate.",
]


def expand(patterns):
    paths = []
    for pattern in patterns:
        matches = sorted(glob.glob(pattern, recursive=True))
        if not matches:
            raise ValueError(f"pattern matched no files: {pattern}")
        paths.extend(Path(match) for match in matches)
    return list(dict.fromkeys(paths))


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def load_lan_run(path, outlier_us=1000):
    """Kernel loaded-minus-baseline deltas in ns by class from one timing.json."""
    document = json.loads(Path(path).read_text(encoding="utf-8"))
    if document.get("mode", "rtt") != "rtt" or not document.get("kernel_rx_timestamps"):
        raise ValueError(f"{path} is not an RTT result with kernel timestamps")

    run = {"same": [], "different": []}
    for sample in document.get("samples", []):
        label = sample.get("class")
        baseline = sample.get("baseline_kernel_rtt_ns")
        loaded = sample.get("loaded_kernel_rtt_ns")
        if label not in run or baseline is None or loaded is None:
            continue

        delta = loaded - baseline
        if abs(delta) <= outlier_us * 1000:
            run[label].append(delta)

    if not run["same"] or not run["different"]:
        raise ValueError(f"{path} lacks complete samples of both classes")
    return run


def load_noise(path, baseline):
    """WAN noise series in ns with None for lost trials, the trial cycle in ns and trace info."""
    metadata, rows = load_client(path)
    if baseline == "none":
        series = [probe_rtt(row, "loaded") for row in rows]
    else:
        series = oracle_deltas(rows, baseline, server_correction=SERVER_CORRECTION[baseline])

    info = {"format": metadata["kind"], "label": metadata.get("label"), "baseline": baseline}
    return series, trial_cycle_ns(rows), info


def aggregate(values, method):
    if method == "mean":
        return statistics.fmean(values)
    if method == "median":
        return statistics.median(values)

    ordered = sorted(values)
    if method == "lower_quartile":
        return ordered[(len(ordered) - 1) // 4]
    if method == "minimum":
        return ordered[0]

    trim = len(ordered) // 5
    return statistics.fmean(ordered[trim : len(ordered) - trim] or ordered)


def auc(same, different):
    wins = 0.0
    for s in same:
        for d in different:
            wins += 1.0 if s > d else 0.5 if s == d else 0.0
    return wins / (len(same) * len(different))


def simulate_round(rng, lan_run, noise, same_count, settings, repeats):
    """One simulated attack. Returns the AUC and the precision of the top same_count."""
    pool = settings.pool
    labels = [True] * same_count + [False] * (pool - same_count)
    rng.shuffle(labels)
    start = rng.randrange(len(noise) - pool * repeats + 1)

    scored = []
    for candidate, is_same in enumerate(labels):
        deltas = lan_run["same" if is_same else "different"]
        observations = []
        for repeat in range(repeats):
            wan = noise[start + repeat * pool + candidate]
            if wan is not None:
                observations.append(rng.choice(deltas) + settings.noise_scale * wan)

        score = aggregate(observations, settings.aggregate) if observations else float("-inf")
        scored.append((score, is_same))

    same_scores = [score for score, is_same in scored if is_same]
    other_scores = [score for score, is_same in scored if not is_same]
    ranked = sorted(scored, key=lambda item: item[0], reverse=True)
    precision = sum(is_same for _, is_same in ranked[:same_count]) / same_count
    return auc(same_scores, other_scores), precision


def quantiles(values):
    ordered = sorted(values)

    def at(q):
        return round(ordered[min(len(ordered) - 1, int(q * (len(ordered) - 1) + 0.5))], 4)

    return {"p05": at(0.05), "median": at(0.5), "p95": at(0.95)}


def estimate(lan_runs, noise_series, settings):
    """Simulated attacks for every repeat count. Returns the same count and one result each."""
    rng = random.Random(settings.seed)
    same_count = max(1, round(settings.pool * settings.same_fraction))
    usable = [series for series in noise_series if len(series) >= settings.pool]

    results = []
    for repeats in settings.repeats:
        candidates = [series for series in usable if len(series) >= settings.pool * repeats]
        if not candidates:
            results.append({"repeats": repeats, "skipped": "traces too short"})
            continue

        aucs, precisions = [], []
        for _ in range(settings.rounds):
            run = rng.choice(lan_runs)
            noise = rng.choice(candidates)
            value_auc, precision = simulate_round(rng, run, noise, same_count, settings, repeats)
            aucs.append(value_auc)
            precisions.append(precision)

        reliable = sum(p >= 0.9 for p in precisions) / len(precisions)
        results.append(
            {
                "repeats": repeats,
                "auc": quantiles(aucs),
                "top_precision": quantiles(precisions),
                "share_of_rounds_with_precision_at_least_0.9": round(reliable, 4),
            }
        )
    return same_count, results


def load_inputs(args):
    """LAN runs with their input entries, noise series, trial cycles and trace entries."""
    lan_paths = expand(args.lan_timing)
    lan_runs = [load_lan_run(path, args.lan_outlier_us) for path in lan_paths]
    lan_inputs = []
    for path, run in zip(lan_paths, lan_runs):
        counts = {label: len(deltas) for label, deltas in run.items()}
        lan_inputs.append({"path": str(path), "sha256": sha256(path), **counts})

    noise_series, cycles, wan_inputs = [], [], []
    for path in expand(args.trace):
        series, cycle, info = load_noise(path, args.baseline)
        noise_series.append(series)
        if cycle:
            cycles.append(cycle)

        complete = sum(value is not None for value in series)
        entry = {"path": str(path), "sha256": sha256(path), "trials": len(series)}
        wan_inputs.append({**info, **entry, "complete": complete})

    return lan_runs, lan_inputs, noise_series, cycles, wan_inputs


def add_attack_cost(results, args, cycle_s):
    """Trials, packets and time of one attack for every result that was not skipped."""
    packets_per_trial = args.chaff + PROBES_PER_TRIAL[args.baseline]
    for result in results:
        if "skipped" in result:
            continue

        trials = args.pool * result["repeats"]
        result["attack_trials"] = trials
        result["attack_packets"] = trials * packets_per_trial
        result["attack_seconds"] = None if cycle_s is None else round(trials * cycle_s, 2)


def print_results(results, same_count):
    for result in results:
        if "skipped" in result:
            print(f"repeats {result['repeats']:3d}: skipped ({result['skipped']})")
            continue

        seconds = result["attack_seconds"]
        duration = "n/a" if seconds is None else f"{seconds:.1f} s"
        precision = result["top_precision"]
        print(
            f"repeats {result['repeats']:3d}: AUC {result['auc']['median']:.3f}  "
            f"top-{same_count} precision {precision['median']:.3f} "
            f"(p05 {precision['p05']:.3f})  time {duration}"
        )


def parse_list(value):
    try:
        items = sorted({int(item) for item in value.split(",")})
    except ValueError as error:
        raise argparse.ArgumentTypeError("expected comma-separated integers") from error

    if not items or items[0] < 1:
        raise argparse.ArgumentTypeError("values must be positive")
    return items


def parse_arguments(argv):
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    trace_help = "wan_burst_client .csv or .json (glob, repeatable)"
    parser.add_argument("--trace", action="append", required=True, help=trace_help)
    lan_help = "CloudLab timing.json with kernel RTTs (glob, repeatable)"
    parser.add_argument("--lan-timing", action="append", required=True, help=lan_help)
    baseline_help = (
        "oracle layout: waited = current oracle (baseline reply awaited), "
        "pipelined = baseline sent right before the burst, none = loaded RTT alone"
    )
    parser.add_argument("--baseline", choices=BASELINES, default="waited", help=baseline_help)
    parser.add_argument("--pool", type=int, default=64, help="candidates per attack")
    fraction_help = "share of candidates on the target queue (1/queues)"
    parser.add_argument("--same-fraction", type=float, default=0.25, help=fraction_help)
    parser.add_argument("--repeats", type=parse_list, default=parse_list("1,3,6,10,20,30"))
    parser.add_argument("--aggregate", choices=AGGREGATES, default="mean")
    scale_help = "multiply the WAN noise for a sensitivity check (0 = LAN only)"
    parser.add_argument("--noise-scale", type=float, default=1.0, help=scale_help)
    parser.add_argument("--lan-outlier-us", type=float, default=1000)
    parser.add_argument("--chaff", type=int, default=16, help="chaff packets per trial")
    parser.add_argument("--rounds", type=int, default=200)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--overwrite", action="store_true")
    args = parser.parse_args(argv)

    if not 0 < args.same_fraction < 1 or args.pool < 2 or args.rounds < 1:
        parser.error("invalid pool, same fraction or round count")
    if args.output and args.output.exists() and not args.overwrite:
        parser.error(f"output already exists: {args.output}")
    return args


def main(argv=None):
    args = parse_arguments(argv)
    try:
        lan_runs, lan_inputs, noise_series, cycles, wan_inputs = load_inputs(args)
        same_count, results = estimate(lan_runs, noise_series, args)
    except (OSError, ValueError, KeyError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1

    cycle_s = statistics.median(cycles) / 1e9 if cycles else None
    add_attack_cost(results, args, cycle_s)
    document = {
        "schema_version": 1,
        "kind": "wan-rtt-oracle-estimate",
        "model": "LAN kernel delta (per run) + WAN path noise (trace), sequential passes",
        "baseline_layout": args.baseline,
        "pool": args.pool,
        "same_candidates": same_count,
        "aggregate": args.aggregate,
        "noise_scale": args.noise_scale,
        "rounds": args.rounds,
        "seed": args.seed,
        "trial_cycle_s": cycle_s,
        "lan_inputs": lan_inputs,
        "wan_inputs": wan_inputs,
        "results": results,
        "limitations": LIMITATIONS,
    }

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        encoded = json.dumps(document, indent=2) + "\n"
        args.output.write_text(encoded, encoding="utf-8", newline="\n")

    print_results(results, same_count)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
