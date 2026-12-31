"""Rank the session's timing runs, replay the selected candidates and verify the outcome."""

import json
import sys

from no_key_results import verify_victim_evidence
from trial_remote import REPOSITORY_ROOT, TrialError, capture_evidence, text_sha256, write_json

RANKER = REPOSITORY_ROOT / "attacker/trafficgen/rank_timing_candidates.py"
# verify_victim_evidence reports this when the target was never reinserted
NO_RESET = "workflow completed without victim-confirmed target reinsertion"


def build_schedule(controller, settings, ranking_runs, work_dir):
    """Rank the passed timing runs named by replay.ranking_from into a replay schedule."""
    replay = settings["replay"]
    if not ranking_runs:
        raise TrialError(f"no passed {replay['ranking_from']} runs to rank")

    command = [sys.executable, str(RANKER)]
    for run in ranking_runs:
        command += ["--holdout", str(run / "timing.json")]
    command += [
        "--selected-count",
        str(replay["selected_count"]),
        "--packets-per-key",
        str(replay["packets_per_key"]),
        "--minimum-repeats",
        str(replay["minimum_repeats"]),
        "--rtt-source",
        replay["rtt_source"],
        "--aggregate",
        replay["aggregate"],
        "--direction",
        replay["direction"],
        "--output",
        str(work_dir / "ranking.json"),
        "--schedule-output",
        str(work_dir / "replay-schedule.json"),
    ]
    # auto takes the side where the expected same-queue minority, one in queue_count, lies
    if replay["direction"] == "auto":
        command += ["--queue-count", str(settings["network"]["queue_count"])]
    if replay["selection"] == "random":
        command += ["--random-seed", str(replay["random_seed"])]

    write_json(work_dir / "ranking-runs.json", [str(run) for run in ranking_runs])
    result = controller.local(command, "rank timing candidates", check=False)
    if result.returncode:
        raise TrialError(f"candidate ranking failed: {result.stderr.strip()[-500:]}")


def execute_replay(controller, settings, remote_dir, work_dir):
    """Replay the schedule against the target and return the summary and victim evidence."""
    repo = controller.settings["remote_repository"]
    network = settings["network"]
    traffic = settings["traffic"]
    replay = settings["replay"]
    schedule_remote = f"{remote_dir}/replay-schedule.json"
    summary_remote = f"{remote_dir}/replay.json"
    controller.upload(
        "attacker", work_dir / "replay-schedule.json", schedule_remote, "upload replay schedule"
    )

    command = [
        "bash",
        f"{repo}/scripts/remote/run_replay.sh",
        repo,
        network["attacker_experiment_ip"],
        network["victim_experiment_ip"],
        traffic["source_port"],
        traffic["destination_port"],
        replay["chaff_port"],
        schedule_remote,
        summary_remote,
        replay["cycles"],
        replay["flush_network"],
        replay["flush_keys"],
        replay["seed"],
        replay["anchor_timeout_ms"],
        replay["timeout_ms"],
        replay["settle_ms"],
        settings["limiter"]["burst"],
        ",".join(map(str, replay["prefix_sizes"])),
    ]
    # The replay exits with 1 when no prefix resets the target, which is a valid outcome
    result = controller.remote_command("attacker", command, "replay ranked schedule", check=False)
    (work_dir / "attacker.stdout.log").write_text(result.stdout, encoding="utf-8")
    (work_dir / "attacker.stderr.log").write_text(result.stderr, encoding="utf-8")
    if result.returncode not in (0, 1):
        raise TrialError(f"replay failed with exit status {result.returncode}")

    replay_local = work_dir / "replay.json"
    controller.download("attacker", summary_remote, replay_local, "download replay summary")
    capture_evidence(controller, settings, remote_dir)
    evidence_local = work_dir / "evidence.json"
    controller.download(
        "victim", f"{remote_dir}/evidence.json", evidence_local, "download victim evidence"
    )
    return replay_local, evidence_local


def attempt_counts(summary):
    """Return the replay attempts and the cycles they admitted or None for a malformed summary."""
    attempts = summary.get("prefix_attempts")
    if not isinstance(attempts, list) or not attempts:
        return None

    rows = [
        attempt.get("admissions") if isinstance(attempt, dict) else None for attempt in attempts
    ]
    if any(not isinstance(row, list) for row in rows):
        return None
    return len(rows), sum(value is True for row in rows for value in row)


def verify_replay(settings, trial_id, capacity, replay_local, evidence_local, work_dir):
    """Check that the replay finished and that the victim saw every reset it claims."""
    replay = settings["replay"]
    summary = json.loads(replay_local.read_text(encoding="utf-8"))
    evidence = json.loads(evidence_local.read_text(encoding="utf-8"))
    if not isinstance(summary, dict):
        raise TrialError("replay summary is not a JSON object")

    victim = verify_victim_evidence(evidence, settings, capacity, trial_id)
    reset = summary.get("status") == "complete"
    complete = (
        summary.get("schema_version") == 1
        and summary.get("method") == "saved-schedule-replay"
        and summary.get("requested_cycles") == replay["cycles"]
        and summary.get("prefix_sizes") == replay["prefix_sizes"]
        and summary.get("error") is None
        and summary.get("status") in ("complete", "failed")
    )
    counts = attempt_counts(summary)
    stats = victim.get("target_stats") or {}
    insertions = min(stats.get("initializations", 0), stats.get("map_insertions", 0))
    # Each attempt flushes and re-anchors the target, which inserts it once. Each admitted cycle
    # needs one more insertion, otherwise the admission could be natural recovery.
    required = None if counts is None else sum(counts)
    consistent = required is not None and insertions >= required

    victim_failures = set(victim["failures"]) - ({NO_RESET} if not reset else set())
    valid = complete and consistent and victim["outcome"] != "invalid" and not victim_failures
    if settings["verification"]["expect"] == "reset":
        valid = valid and reset

    ranking = json.loads((work_dir / "ranking.json").read_text(encoding="utf-8"))
    report = {
        "valid": valid,
        "expect": settings["verification"]["expect"],
        "selection": replay["selection"],
        "outcome": "reset" if reset else "no-reset",
        "selected_prefix_size": summary.get("selected_prefix_size"),
        "prefix_attempts": [
            {
                "candidate_count": attempt.get("candidate_count"),
                "admitted_cycles": sum(value is True for value in attempt.get("admissions", [])),
                "status": attempt.get("status"),
            }
            for attempt in summary.get("prefix_attempts", [])
            if isinstance(attempt, dict)
        ],
        "replay_attempts": None if counts is None else counts[0],
        "admitted_cycles_all_attempts": None if counts is None else counts[1],
        "required_target_insertions": required,
        "observed_target_insertions": insertions,
        "total_packets_sent": summary.get("total_packets_sent"),
        "ranking_evaluation": ranking.get("evaluator_only"),
        "victim": victim,
        "schedule_sha256": text_sha256(work_dir / "replay-schedule.json"),
    }
    write_json(work_dir / "replay-verification.json", report)
    if not valid:
        raise TrialError("replay outcome is incomplete or lacks matching victim evidence")
    return report
