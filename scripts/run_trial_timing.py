"""Run RTT timing trials and check their queue placement and effect."""

import json
import sys

from experiment_config_timing import background_packets_per_source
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


def receive_cpus(settings):
    affinity = settings["network"]["irq_affinity"]
    return ",".join(map(str, affinity["cpus"])) if affinity["enabled"] else ""


def control_idle_states(controller, settings, remote_dir, action, *, check=True):
    """Disable the configured idle states on the receive CPUs, or restore them."""
    repo = controller.settings["remote_repository"]
    command = ["bash", f"{repo}/scripts/remote/cpu_idle.sh", action, remote_dir]
    command.append(receive_cpus(settings))
    if action == "start":
        command += settings["timing"]["disabled_idle_states"]
    return controller.remote_command(
        "victim", command, f"{action} disabled idle states", check=check
    )


def victim_snapshot(controller, settings, work_dir, name):
    """Record the victim's per-queue NIC counters and idle-state usage."""
    repo = controller.settings["remote_repository"]
    result = controller.remote_command(
        "victim",
        [
            "python3",
            f"{repo}/scripts/remote/timing_snapshot.py",
            "--address",
            settings["network"]["victim_experiment_ip"],
            "--cpus",
            receive_cpus(settings),
        ],
        f"victim snapshot {name}",
    )
    path = work_dir / f"victim-snapshot-{name}.json"
    path.write_text(result.stdout, encoding="utf-8")
    return path


def start_background(controller, settings, remote_dir, rss_path):
    repo = controller.settings["remote_repository"]
    timing = settings["timing"]
    traffic = settings["traffic"]
    controller.remote_command(
        "attacker",
        [
            "bash",
            f"{repo}/scripts/remote/background_load.sh",
            "start",
            remote_dir,
            repo,
            settings["network"]["attacker_experiment_ip"],
            traffic["destination"],
            rss_path,
            timing["background_sources"],
            background_packets_per_source(timing),
            timing["background_pps"],
            timing["burst_destination_port"],
            traffic["packet_size"],
        ],
        "start background load",
    )


def finish_background(controller, settings, remote_dir, work_dir):
    """Require the background load to outlast the timing run, then wait for its summary."""
    repo = controller.settings["remote_repository"]
    controller.remote_command(
        "attacker",
        [
            "bash",
            f"{repo}/scripts/remote/background_load.sh",
            "finish",
            remote_dir,
            settings["timing"]["background_seconds"] * 2 + 10,
        ],
        "finish background load",
    )
    for name in ("background.json", "background.log"):
        controller.download("attacker", f"{remote_dir}/{name}", work_dir / name, f"download {name}")


def execute_timing(controller, settings, remote_dir, rss_path, work_dir):
    """Run the timing sender and return its summary and the limiter evidence, if attached."""
    repo = controller.settings["remote_repository"]
    timing = settings["timing"]
    if settings["traffic"]["dry_run_first"]:
        controller.remote_command(
            "attacker", timing_arguments(settings, rss_path, "", repo, True), "timing dry run"
        )

    victim_snapshot(controller, settings, work_dir, "before")
    if timing["background_pps"]:
        start_background(controller, settings, remote_dir, rss_path)
    result = controller.remote_command(
        "attacker",
        timing_arguments(settings, rss_path, f"{remote_dir}/timing.json", repo),
        "execute timing trial",
    )
    (work_dir / "attacker.stdout.log").write_text(result.stdout, encoding="utf-8")
    (work_dir / "attacker.stderr.log").write_text(result.stderr, encoding="utf-8")
    if timing["background_pps"]:
        finish_background(controller, settings, remote_dir, work_dir)
    victim_snapshot(controller, settings, work_dir, "after")

    timing_local = work_dir / "timing.json"
    controller.download(
        "attacker", f"{remote_dir}/timing.json", timing_local, "download timing summary"
    )
    evidence_local = None
    if timing["attach_limiter"]:
        capture_evidence(controller, settings, remote_dir)
        evidence_local = work_dir / "evidence.json"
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


def idle_state_report(settings, work_dir):
    """Return the idle-state usage during the run and fail if a disabled state was entered."""
    before, after = (
        json.loads((work_dir / f"victim-snapshot-{name}.json").read_text(encoding="utf-8"))
        for name in ("before", "after")
    )
    start = {(state["cpu"], state["state"]): state for state in before["idle_states"]}
    disabled = set(settings["timing"]["disabled_idle_states"])
    report = []
    for state in after["idle_states"]:
        first = start[(state["cpu"], state["state"])]
        entry = {
            "cpu": state["cpu"],
            "name": state["name"],
            "disabled": state["disabled"],
            "usage": state["usage"] - first["usage"],
            "time_us": state["time_us"] - first["time_us"],
        }
        if entry["disabled"] != (entry["name"] in disabled):
            raise TrialError(f"idle state {entry['name']} on CPU {entry['cpu']} has changed")
        if entry["disabled"] and entry["usage"]:
            raise TrialError(f"disabled idle state {entry['name']} was entered")
        report.append(entry)
    return report


def verify_timing_trial(controller, settings, timing_local, evidence_local, work_dir):
    timing = settings["timing"]
    placement_local = work_dir / "placement-verification.json"
    analysis_local = work_dir / "timing-analysis.json"
    command = [
        sys.executable,
        str(TIMING_VERIFIER),
        "--summary",
        str(timing_local),
        "--output",
        str(placement_local),
    ]
    # Without XDP the NIC's own per-queue counters account for the packets
    if evidence_local is None:
        command += [
            "--nic-before",
            str(work_dir / "victim-snapshot-before.json"),
            "--nic-after",
            str(work_dir / "victim-snapshot-after.json"),
        ]
    else:
        command += ["--evidence", str(evidence_local)]
    if timing["background_pps"]:
        command += ["--background", str(work_dir / "background.json")]
    placement = controller.local(command, "verify timing placement", check=False)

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
        "idle_states": idle_state_report(settings, work_dir),
    }
