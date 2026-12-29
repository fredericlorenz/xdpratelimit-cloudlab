#!/usr/bin/env python3
"""Summarize no-key trials per arm for the results tables.

Each trial contributes its status, the victim's reset evidence, the packets and time of every
stage, the share of the attack set on the target queue and its admissions. Trials of one arm,
which share a results directory and differ only in their seed, are then pooled. Admissions are
summed and costs are given as medians over the passed trials.
"""

import argparse
import json
import statistics
from datetime import datetime
from pathlib import Path

# The flow set whose ground truth shows how well the attacker found the target's queue
ATTACK_SETS = {
    "direct": "working_set",
    "rank": "ranked_set",
    "rank-generalization": "ranked_set",
    "class-model": "minimal_class_set",
    "blind": None,
}


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def stage_seconds(stage):
    if not stage.get("started_utc") or not stage.get("finished_utc"):
        return None

    started = datetime.fromisoformat(stage["started_utc"])
    finished = datetime.fromisoformat(stage["finished_utc"])
    return round((finished - started).total_seconds(), 3)


def report_packets(report):
    for field in ("total_packets_sent", "packets_sent"):
        if isinstance(report.get(field), int):
            return report[field]

    # A transfer opens one oracle per target port
    counts = [target.get("packets_sent") for target in report.get("targets", [])]
    if counts and all(isinstance(count, int) for count in counts):
        return sum(counts)

    return None


def stage_packets(trial, stage):
    """Return the packets of one stage process, whose counter every artifact copies."""
    counts = []
    for name in stage.get("artifacts", []):
        path = trial / name
        if name.endswith(".json") and path.exists():
            count = report_packets(read(path))
            if count is not None:
                counts.append(count)

    return max(counts) if counts else None


def total(values):
    return None if not values or None in values else round(sum(values), 3)


def trial_row(trial, manifest):
    config = manifest.get("settings", {})
    workflow = config.get("workflow", {})
    stages = {
        name: {"seconds": stage_seconds(stage), "packets": stage_packets(trial, stage)}
        for name, stage in manifest.get("stages", {}).items()
    }

    attack_set = ATTACK_SETS.get(workflow.get("mode"))
    truth_path = trial / "ground-truth.json"
    truth = read(truth_path) if truth_path.exists() else {}
    verification = manifest.get("victim_verification", {})

    return {
        "trial": trial.name,
        "configuration": config.get("controller", {}).get("results_directory"),
        # Trials from before matrix configurations have no arm and one setting per mode
        "arm": manifest.get("arm", workflow.get("mode")),
        "mode": workflow.get("mode"),
        "seed": workflow.get("seed"),
        "status": manifest.get("status"),
        "victim": verification.get("outcome"),
        "resets": verification.get("confirmed_reset_lower_bound"),
        "stages": stages,
        "packets": total([stage["packets"] for stage in stages.values()]),
        "seconds": total([stage["seconds"] for stage in stages.values()]),
        "target_queue_fraction": truth.get(attack_set, {}).get("target_queue_fraction"),
        "outcome": manifest.get("workflow_outcome", {}),
    }


def add_counts(pooled, counts):
    for key, value in counts.items():
        entry = pooled.setdefault(key, {"trials": 0, "admitted": 0})
        entry["trials"] += value["trials"]
        entry["admitted"] += value["admitted"]


def add_replays(pooled, runs):
    for run in runs:
        key = f"{run['start_state']} +{run['extra_keys']}"
        entry = pooled.setdefault(key, {"cycles": 0, "admitted": 0})
        entry["cycles"] += run["cycles"] or 0
        entry["admitted"] += run["admitted"] or 0


def median(values):
    values = [value for value in values if value is not None]
    return round(statistics.median(values), 3) if values else None


def pool(rows):
    """Pool the trials of one arm."""
    passed = [row for row in rows if row["status"] == "passed"]
    summary = {
        "configuration": rows[0]["configuration"],
        "arm": rows[0]["arm"],
        "mode": rows[0]["mode"],
        "trials": len(rows),
        "passed": len(passed),
        "reset_confirmed": sum(row["victim"] == "reset-confirmed" for row in rows),
        "seeds": sorted({row["seed"] for row in rows if row["seed"] is not None}),
        "median_packets": median([row["packets"] for row in passed]),
        "median_seconds": median([row["seconds"] for row in passed]),
        "median_target_queue_fraction": median([row["target_queue_fraction"] for row in passed]),
    }

    # Trials from older code versions may lack some outcome fields
    outcomes = [row["outcome"] for row in passed]
    if summary["mode"] == "direct":
        summary["admitted"] = sum(outcome.get("admitted", 0) for outcome in outcomes)
        summary["observations"] = sum(outcome.get("observations", 0) for outcome in outcomes)

    if summary["mode"] == "rank":
        summary["median_selected_size"] = median(
            [outcome.get("selected_size") for outcome in outcomes]
        )
        summary["holdout_admitted"] = sum(
            outcome.get("holdout_admitted", 0) for outcome in outcomes
        )
        summary["holdout_observations"] = sum(
            outcome.get("holdout_observations", 0) for outcome in outcomes
        )
        summary["replays"] = {}
        for outcome in outcomes:
            add_replays(summary["replays"], outcome.get("replays", []))

    if summary["mode"] == "class-model":
        summary["admitted"] = sum(outcome.get("admitted", 0) for outcome in outcomes)
        summary["observations"] = sum(outcome.get("observations", 0) for outcome in outcomes)
        summary["median_minimal_size"] = median(
            [outcome.get("minimal_size") for outcome in outcomes]
        )
        summary["minimal_replays"] = {}
        summary["transfer"] = {"cycles": 0, "admitted": 0}
        for outcome in outcomes:
            add_replays(summary["minimal_replays"], outcome.get("minimal_replays", []))
            for target in outcome.get("transfers", []):
                summary["transfer"]["cycles"] += target["cycles"]
                summary["transfer"]["admitted"] += target["admitted"]

    if summary["mode"] == "blind":
        summary["counts"] = {}
        for outcome in outcomes:
            add_counts(summary["counts"], outcome.get("counts", {}))

    if summary["mode"] == "rank-generalization":
        summary["counts"] = {"predicted": {}, "control": {}}
        for outcome in outcomes:
            for kind in ("predicted", "control"):
                add_counts(summary["counts"][kind], outcome.get("counts", {}).get(kind, {}))

    return summary


def find_trials(paths):
    trials = []
    for path in paths:
        for manifest_path in sorted(path.rglob("manifest.json")):
            manifest = read(manifest_path)
            if manifest.get("kind") == "no_key_trial":
                trials.append(trial_row(manifest_path.parent, manifest))

    return trials


def summarize(paths):
    rows = find_trials(paths)
    groups = {}
    for row in rows:
        groups.setdefault((row["configuration"], row["arm"], row["mode"]), []).append(row)

    return {
        "schema_version": 1,
        "arms": [pool(group) for group in groups.values()],
        "trials": rows,
    }


def ratio(admitted, total_count):
    return f"{admitted}/{total_count}" + (f" ({admitted / total_count:.0%})" if total_count else "")


def summary_lines(summary):
    lines = []
    for group in summary["arms"]:
        label = (
            group["mode"] if group["arm"] == group["mode"] else f"{group['arm']}, {group['mode']}"
        )
        lines.append(
            f"{group['configuration']} ({label}): {group['passed']}/{group['trials']} "
            f"passed, {group['reset_confirmed']} reset-confirmed, seeds {group['seeds']}"
        )

        costs = []
        if group["median_packets"] is not None:
            costs.append(f"{round(group['median_packets']):,} packets")
        if group["median_seconds"] is not None:
            costs.append(f"{group['median_seconds']:.1f} s")
        if group["median_target_queue_fraction"] is not None:
            costs.append(f"{group['median_target_queue_fraction']:.0%} on the target queue")
        if costs:
            lines.append("  median " + ", ".join(costs))

        if "holdout_admitted" in group:
            lines.append(
                f"  selected size {group['median_selected_size']}, holdout "
                f"{ratio(group['holdout_admitted'], group['holdout_observations'])}"
            )
        if "observations" in group:
            lines.append(f"  replay {ratio(group['admitted'], group['observations'])}")

        if "median_minimal_size" in group:
            transfer = group["transfer"]
            lines.append(
                f"  minimal size {group['median_minimal_size']}, transfer "
                f"{ratio(transfer['admitted'], transfer['cycles'])}"
            )

        for name in ("replays", "minimal_replays"):
            for key, value in group.get(name, {}).items():
                lines.append(f"  {name} {key}: {ratio(value['admitted'], value['cycles'])}")

        # Blind trials have one table of sizes, generalization one per set kind
        tables = {"blind": group["counts"]} if group["mode"] == "blind" else group.get("counts", {})
        for kind, table in tables.items():
            for size, value in sorted(table.items(), key=lambda item: int(item[0])):
                lines.append(f"  {kind} {size}: {ratio(value['admitted'], value['trials'])}")

    return lines


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("paths", nargs="+", type=Path, help="trial or results directories")
    parser.add_argument("--output", type=Path, help="write the full summary as JSON")
    args = parser.parse_args(argv)

    summary = summarize(args.paths)
    if args.output:
        args.output.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    print("\n".join(summary_lines(summary)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
