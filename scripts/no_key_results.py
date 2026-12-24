"""Validate victim evidence and summarize no-key workflow results."""

import hashlib
import json
import socket
import sys
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPOSITORY_ROOT / "victim/ratelimit"))
from verify_attack import MAP_MODES, unpack_aggregate_evidence  # noqa: E402


def index_result_files(result_directory):
    return {
        path.name: {
            "bytes": path.stat().st_size,
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        }
        for path in sorted(result_directory.iterdir())
        if path.is_file() and path.name != "manifest.json"
    }


def verify_victim_evidence(evidence, config, capacity, trial_id):
    failures = []

    def require(condition, message):
        if not condition:
            failures.append(message)

    try:
        observed_config, stats = unpack_aggregate_evidence(evidence)
        actual_entries = int(evidence["maps"]["rl_state"]["info"]["max_entries"])
    except (KeyError, TypeError, ValueError, IndexError) as error:
        return {
            "valid": False,
            "outcome": "invalid",
            "failures": [f"could not decode victim evidence: {error}"],
        }

    limiter = config["limiter"]
    require(
        actual_entries == capacity["derived_max_entries"],
        "actual state-map capacity differs from the resolved capacity",
    )
    require(observed_config["trial_id"] == trial_id, "victim evidence belongs to a different trial")
    require(
        observed_config["rate_pps"] == limiter["rate_pps"]
        and observed_config["burst"] == limiter["burst"],
        "victim rate or burst differs from the experiment configuration",
    )
    require(
        observed_config["key_mode"] == 0,
        "no-key experiment did not use source-address limiter keys",
    )
    require(
        observed_config["map_mode"] == MAP_MODES.index(limiter["map_mode"]),
        "victim map mode differs from the experiment configuration",
    )
    require(observed_config["target_enabled"] == 1, "victim target auditing was not enabled")

    expected_source = int.from_bytes(socket.inet_aton(limiter["target_source"]), sys.byteorder)
    require(
        observed_config["target_saddr"] == expected_source,
        "victim audited a different target source",
    )
    require(stats["passed"] + stats["dropped"] > 0, "victim did not audit any target packets")

    reset_confirmed = (
        stats["initializations"] >= 2
        and stats["map_insertions"] >= 2
        and stats["latest_created_ns"] > stats["first_created_ns"]
    )
    require(reset_confirmed, "workflow completed without victim-confirmed target reinsertion")

    reset_lower_bound = max(0, min(stats["initializations"], stats["map_insertions"]) - 1)
    return {
        "valid": not failures,
        "outcome": "reset-confirmed" if reset_confirmed else "no-reset-observed",
        "failures": failures,
        "actual_max_entries": actual_entries,
        "expected_max_entries": capacity["derived_max_entries"],
        "confirmed_reset_lower_bound": reset_lower_bound,
        "target_stats": stats,
    }


def read_report(result_directory, name):
    report = json.loads((result_directory / name).read_text(encoding="utf-8"))
    if not isinstance(report, dict):
        raise ValueError(f"{name} does not contain a JSON object")

    return report


def admission_counts(rows, field):
    counts = {}
    for row in rows:
        if not isinstance(row, dict) or field not in row:
            continue

        value = counts.setdefault(str(row[field]), {"trials": 0, "admitted": 0})
        value["trials"] += 1
        value["admitted"] += bool(row.get("admitted"))

    return counts


def replay_runs(report):
    return [
        {
            "extra_keys": run.get("extra_keys"),
            "start_state": run.get("start_state"),
            "unique_sources": run.get("unique_sources"),
            "cycles": run.get("executed_cycles"),
            "admitted": run.get("admitted"),
        }
        for run in report.get("runs", [])
    ]


def workflow_outcome(result_directory, mode):
    if mode == "direct":
        report = read_report(result_directory, "direct-replay.json")
        admissions = report.get("replay_admissions", [])
        complete = report.get("status") == "complete" and bool(admissions)

        return {
            "kind": "direct-replay",
            "outcome": "completed" if complete else "incomplete",
            "observations": len(admissions),
            "admitted": sum(bool(value) for value in admissions),
        }

    if mode == "rank":
        report = read_report(result_directory, "rank-result.json")
        replay = read_report(result_directory, "rank-replay.json")
        holdout = report.get("holdout", [])
        runs = replay_runs(replay)
        complete = (
            report.get("status") == "complete"
            and report.get("selected_set")
            and replay.get("status") == "complete"
            and bool(runs)
        )

        return {
            "kind": "ranked-eviction-set",
            "outcome": "completed" if complete else "incomplete",
            "selected_size": report.get("selected_size"),
            "holdout_observations": len(holdout),
            "holdout_admitted": sum(bool(value) for value in holdout),
            "replays": runs,
        }

    if mode == "blind":
        report = read_report(result_directory, "blind-sweep.json")
        counts = admission_counts(report.get("trials", []), "count")
        complete = report.get("status") == "complete" and bool(counts)

        return {
            "kind": "blind-random-sweep",
            "outcome": "completed" if complete else "incomplete",
            "counts": counts,
        }

    if mode == "class-model":
        model = read_report(result_directory, "class-model-result.json")
        replay = read_report(result_directory, "class-model-replay.json")
        minimal = read_report(result_directory, "class-minimal.json")
        transfer = read_report(result_directory, "class-transfer.json")
        admissions = replay.get("admissions", [])
        minimal_runs = replay_runs(minimal)
        targets = [
            {
                "target_port": target.get("target_port"),
                "target_class": target.get("target_class"),
                "unique_sources": target.get("unique_sources"),
                "cycles": target.get("executed_cycles", 0),
                "admitted": target.get("admitted", 0),
            }
            for target in transfer.get("targets", [])
        ]
        complete = (
            model.get("status") == "validated"
            and replay.get("status") == "complete"
            and bool(admissions)
            and minimal.get("status") == "complete"
            and bool(minimal_runs)
            and transfer.get("status") == "complete"
            and bool(targets)
        )

        return {
            "kind": "rss-class-model",
            "outcome": "completed" if complete else "incomplete",
            "observations": len(admissions),
            "admitted": sum(bool(value) for value in admissions),
            "chaff_packets_per_cycle": replay.get("chaff_packets_per_cycle"),
            "active_class": transfer.get("model_active_class"),
            "minimal_size": minimal.get("minimal_size"),
            "minimal_replays": minimal_runs,
            "transfers": targets,
        }

    if mode == "rank-generalization":
        report = read_report(result_directory, "rank-generalization.json")
        trials = report.get("trials", [])
        counts = {
            kind: admission_counts([row for row in trials if row.get("kind") == kind], "count")
            for kind in ("predicted", "control")
        }
        complete = report.get("status") == "complete" and all(counts.values())

        return {
            "kind": "rank-generalization",
            "outcome": "completed" if complete else "incomplete",
            "holdout_sets": len(report.get("holdouts", [])),
            "counts": counts,
        }

    raise ValueError(f"unsupported no-key workflow mode: {mode}")
