"""Run RTT timing trials and check their queue placement and effect."""

import json
import sys

from trial_remote import REPOSITORY_ROOT, TrialError, capture_evidence

TIMING_VERIFIER = REPOSITORY_ROOT / "victim/ratelimit/verify_timing.py"
TIMING_ANALYZER = REPOSITORY_ROOT / "attacker/trafficgen/analyze_timing.py"


def timing_arguments(settings, rss_path, summary_path, repo, dry_run=False):
    network = settings["network"]
    traffic = settings["traffic"]
    timing = settings["timing"]
    return [
        "bash",
        f"{repo}/scripts/remote/run_timing.sh",
        repo,
        network["attacker_experiment_ip"],
        traffic["destination"],
        traffic["source"],
        traffic["key"],
        traffic["keys"],
        traffic["packets_per_key"],
        traffic.get("packet_size", ""),
        traffic["rate_pps"],
        rss_path,
        traffic["source_port"],
        "" if traffic["target_queue"] is None else traffic["target_queue"],
        traffic["destination_port"],
        timing["burst_destination_port"],
        timing["trials"],
        timing["timeout_ms"],
        timing["anchor_timeout_ms"],
        timing["interval_ms"],
        timing["seed"],
        int(timing["fresh_keys"]),
        int(timing["paired_trials"]),
        int(timing["blind_candidates"]),
        timing["order_seed"],
        timing["prefill_keys"],
        timing["probe_placement"],
        timing["passes"],
        int(timing["adjacent_passes"]),
        timing["loaded_probes"],
        int(dry_run),
        summary_path,
    ]


def execute_timing(controller, settings, remote_dir, rss_path, work_dir):
    repo = controller.settings["remote_repository"]
    if settings["traffic"]["dry_run_first"]:
        controller.remote_command(
            "attacker", timing_arguments(settings, rss_path, "", repo, True), "timing dry run"
        )

    result = controller.remote_command(
        "attacker",
        timing_arguments(settings, rss_path, f"{remote_dir}/timing.json", repo),
        "execute timing trial",
    )
    (work_dir / "attacker.stdout.log").write_text(result.stdout, encoding="utf-8")
    (work_dir / "attacker.stderr.log").write_text(result.stderr, encoding="utf-8")

    capture_evidence(controller, settings, remote_dir)
    timing_local = work_dir / "timing.json"
    evidence_local = work_dir / "evidence.json"
    controller.download(
        "attacker", f"{remote_dir}/timing.json", timing_local, "download timing summary"
    )
    controller.download(
        "victim", f"{remote_dir}/evidence.json", evidence_local, "download victim evidence"
    )
    controller.download(
        "victim",
        f"{remote_dir}/echo-endpoint.log",
        work_dir / "echo-endpoint.log",
        "download timing echo log",
    )
    return timing_local, evidence_local


def verify_timing_trial(controller, settings, timing_local, evidence_local, work_dir):
    timing = settings["timing"]
    placement_local = work_dir / "placement-verification.json"
    analysis_local = work_dir / "timing-analysis.json"
    placement = controller.local(
        [
            sys.executable,
            str(TIMING_VERIFIER),
            "--summary",
            str(timing_local),
            "--evidence",
            str(evidence_local),
            "--output",
            str(placement_local),
        ],
        "verify timing placement",
        check=False,
    )

    command = [
        sys.executable,
        str(TIMING_ANALYZER),
        str(timing_local),
        "--output",
        str(analysis_local),
        "--permutations",
        str(timing["permutations"]),
        "--seed",
        str(timing["seed"]),
        "--alpha",
        str(timing["alpha"]),
        "--min-auc",
        str(timing["min_auc"]),
        "--rtt-source",
        timing["rtt_source"],
    ]
    if timing["expect_effect"]:
        command.append("--expect-effect")
    analysis = controller.local(command, "analyze timing trial", check=False)

    # Both reports stay in the trial directory when a check fails
    if placement.returncode:
        raise TrialError("timing traffic did not match the predicted RSS queues")
    if not analysis_local.is_file():
        raise TrialError(f"timing analysis failed: {analysis.stderr.strip()[-500:]}")
    if analysis.returncode:
        raise TrialError("timing trial did not meet the configured effect threshold")
    return {
        "placement_verification": json.loads(placement_local.read_text(encoding="utf-8")),
        "timing_analysis": json.loads(analysis_local.read_text(encoding="utf-8")),
    }
