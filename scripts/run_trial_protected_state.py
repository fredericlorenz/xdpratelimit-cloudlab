"""Run and verify penalty-sketch and protected penalty table trials."""

import json
import struct
import sys
import time

from trial_remote import REPOSITORY_ROOT, TrialError, capture_live_snapshot, write_json


def verify_sketch_benchmark(transcript, settings):
    if not isinstance(transcript, dict):
        return {
            "valid": False,
            "outcome": "invalid",
            "failures": ["benchmark output must be a JSON object"],
            "paired_delta_ns": [],
        }

    benchmark = settings["benchmark"]
    limiter = settings["limiter"]
    expected = {
        "method": "BPF_PROG_TEST_RUN",
        "path": "existing-source",
        "feature": "penalty-sketch",
        "map_mode": "shared-local",
        "repeat": benchmark["repeat"],
        "rounds": benchmark["rounds"],
        "sketch_rows": limiter["sketch_rows"],
        "sketch_columns": limiter["sketch_columns"],
        "sketch_seed": 1,
    }

    failures = [
        f"benchmark {key} differs from configuration"
        for key, value in expected.items()
        if transcript.get(key) != value
    ]

    off, on = transcript.get("off_ns"), transcript.get("on_ns")
    if (
        not isinstance(off, list)
        or not isinstance(on, list)
        or len(off) != benchmark["rounds"]
        or len(on) != benchmark["rounds"]
        or any(type(value) is not int or value <= 0 for value in [*off, *on])
    ):
        failures.append("benchmark paired durations are incomplete")

    return {
        "valid": not failures,
        "outcome": "measured" if not failures else "invalid",
        "failures": failures,
        "paired_delta_ns": [enabled - disabled for disabled, enabled in zip(off, on)]
        if not failures
        else [],
    }


def verify_contention_benchmark(transcript, settings):
    if not isinstance(transcript, dict):
        return {
            "valid": False,
            "outcome": "invalid",
            "failures": ["benchmark output must be a JSON object"],
        }

    benchmark, limiter = settings["benchmark"], settings["limiter"]
    expected = {
        "method": "BPF_PROG_TEST_RUN",
        "path": "concurrent-existing-source",
        "feature": "penalty-sketch",
        "threads": benchmark["threads"],
        "repeat": benchmark["repeat"],
        "rounds": benchmark["rounds"],
        "sketch_rows": limiter["sketch_rows"],
        "sketch_columns": limiter["sketch_columns"],
        "source_mode": benchmark["source_mode"],
    }

    failures = [
        f"benchmark {key} differs from configuration"
        for key, value in expected.items()
        if transcript.get(key) != value
    ]

    samples = transcript.get("samples")
    if not isinstance(samples, list) or len(samples) != 2 * benchmark["rounds"]:
        failures.append("benchmark samples are incomplete")
    else:
        for pair in (samples[i : i + 2] for i in range(0, len(samples), 2)):
            if {sample.get("enabled") for sample in pair if isinstance(sample, dict)} != {
                False,
                True,
            }:
                failures.append("benchmark pair lacks off/on samples")
                break

        for sample in samples:
            if not isinstance(sample, dict) or any(
                type(sample.get(key)) is not int or sample[key] < 0
                for key in (
                    "rx",
                    "passed",
                    "dropped",
                    "busy",
                    "contention",
                    "rate",
                    "fail",
                    "wall_ns",
                )
            ):
                failures.append("benchmark sample has invalid counters")
                break

            if (
                sample["rx"] != benchmark["threads"] * benchmark["repeat"]
                or sample["wall_ns"] == 0
                or sample["passed"] + sample["dropped"] != sample["rx"]
                or sample["dropped"]
                < (sample["busy"] + sample["contention"] + sample["rate"] + sample["fail"])
                or sample["fail"]
                or sample["rate"]
                or (sample.get("enabled") is False and sample["busy"] != 0)
            ):
                failures.append("benchmark sample has inconsistent packet accounting")
                break

    other_drops = (
        [
            sample["dropped"]
            - sample["busy"]
            - sample["contention"]
            - sample["rate"]
            - sample["fail"]
            for sample in samples
        ]
        if not failures
        else []
    )

    return {
        "valid": not failures,
        "outcome": "measured" if not failures else "invalid",
        "failures": failures,
        "other_drops": other_drops,
    }


def run_sketch_benchmark(controller, settings, work_dir):
    repo = controller.settings["remote_repository"]
    benchmark = settings["benchmark"]
    target = "contention-benchmark" if benchmark["kind"] == "sketch-contention" else "benchmark"
    controller.remote_command(
        "victim",
        ["make", "-C", f"{repo}/victim/ratelimit", target],
        "build penalty-sketch benchmark",
    )

    if benchmark["kind"] == "sketch-contention":
        command = [
            "sudo",
            f"{repo}/victim/ratelimit/ratelimit_contention_bench",
            f"{repo}/victim/ratelimit/ratelimit_sketch.bpf.o",
            benchmark["threads"],
            benchmark["repeat"],
            benchmark["rounds"],
            settings["limiter"]["sketch_rows"],
            settings["limiter"]["sketch_columns"],
            benchmark["source_mode"],
        ]
    else:
        command = [
            "sudo",
            "taskset",
            "-c",
            "0",
            f"{repo}/victim/ratelimit/ratelimit_bench",
            f"{repo}/victim/ratelimit/ratelimit_sketch.bpf.o",
            benchmark["repeat"],
            benchmark["rounds"],
            settings["limiter"]["sketch_rows"],
            settings["limiter"]["sketch_columns"],
        ]

    label = (
        "measure penalty-sketch contention"
        if benchmark["kind"] == "sketch-contention"
        else "measure penalty-sketch hot path"
    )
    result = controller.remote_command("victim", command, label)
    transcript = json.loads(result.stdout)
    write_json(work_dir / "benchmark.json", transcript)

    report = (
        verify_contention_benchmark(transcript, settings)
        if benchmark["kind"] == "sketch-contention"
        else verify_sketch_benchmark(transcript, settings)
    )
    write_json(work_dir / "verification.json", report)
    return report


def live_traffic_arguments(settings, rss_path, summary_path, repo):
    network, traffic, study = (
        settings["network"],
        settings["traffic"],
        settings["live_contention"],
    )
    packets_per_flow = study["packets"] // study["flows"]
    return [
        "bash",
        f"{repo}/scripts/remote/run_live_contention.sh",
        repo,
        network["attacker_experiment_ip"],
        traffic["destination"],
        traffic["source"],
        study["flows"],
        packets_per_flow,
        traffic["rate_pps"],
        rss_path,
        traffic["source_port"],
        traffic["destination_port"],
        traffic["flow_seed"],
        summary_path,
    ]


def prepare_live_contention(controller, settings):
    controller.remote_command(
        "attacker",
        [
            "sudo",
            "arping",
            "-f",
            "-q",
            "-c",
            "1",
            "-w",
            "2",
            settings["network"]["victim_experiment_ip"],
        ],
        "confirm sender neighbor",
    )

    for route in settings["network"]["blackhole_routes"]:
        controller.remote_command(
            "victim",
            ["sudo", "ip", "route", "replace", "blackhole", route],
            "blackhole reply route",
        )


def run_live_contention(controller, settings, remote_dir, rss_remote_path, work_dir):
    repo = controller.settings["remote_repository"]
    victim_ip = settings["network"]["victim_experiment_ip"]
    attacker_ip = settings["network"]["attacker_experiment_ip"]
    before_victim = f"{remote_dir}/live-before-victim.json"
    before_attacker = f"{remote_dir}/live-before-attacker.json"
    after_victim = f"{remote_dir}/live-after-victim.json"
    after_attacker = f"{remote_dir}/live-after-attacker.json"
    summary = f"{remote_dir}/live-sender.json"

    capture_live_snapshot(controller, "victim", victim_ip, before_victim, True)
    capture_live_snapshot(controller, "attacker", attacker_ip, before_attacker)
    result = controller.remote_command(
        "attacker",
        live_traffic_arguments(settings, rss_remote_path, summary, repo),
        "run live-NIC contention traffic",
    )
    (work_dir / "attacker.stdout.log").write_text(result.stdout, encoding="utf-8")
    (work_dir / "attacker.stderr.log").write_text(result.stderr, encoding="utf-8")
    time.sleep(settings["verification"]["drain_seconds"])
    capture_live_snapshot(controller, "victim", victim_ip, after_victim, True)
    capture_live_snapshot(controller, "attacker", attacker_ip, after_attacker)

    downloads = {
        "before-victim.json": ("victim", before_victim),
        "before-attacker.json": ("attacker", before_attacker),
        "after-victim.json": ("victim", after_victim),
        "after-attacker.json": ("attacker", after_attacker),
        "sender.json": ("attacker", summary),
    }
    for filename, (role, remote_path) in downloads.items():
        controller.download(role, remote_path, work_dir / filename, f"download {filename}")

    verification = work_dir / "verification.json"
    result = controller.local(
        [
            sys.executable,
            str(REPOSITORY_ROOT / "scripts/verify_live_contention.py"),
            "--settings",
            str(work_dir / "settings.json"),
            "--sender",
            str(work_dir / "sender.json"),
            "--before-victim",
            str(work_dir / "before-victim.json"),
            "--after-victim",
            str(work_dir / "after-victim.json"),
            "--before-attacker",
            str(work_dir / "before-attacker.json"),
            "--after-attacker",
            str(work_dir / "after-attacker.json"),
            "--output",
            str(verification),
        ],
        "verify live-NIC contention evidence",
        check=False,
    )

    report = json.loads(verification.read_text(encoding="utf-8"))
    if result.returncode:
        raise TrialError("live-NIC contention evidence is incomplete or invalid")
    return report


def check_sketch_report(settings, report):
    configured_sketch = settings["limiter"].get("sketch_rows", 0)
    observed_config = report.get("config", {})
    if observed_config.get("sketch_rows") != configured_sketch:
        raise TrialError("attached penalty-sketch row count differs from configuration")
    if configured_sketch:
        if observed_config.get("sketch_columns") != settings["limiter"]["sketch_columns"]:
            raise TrialError("attached penalty-sketch width differs from configuration")
        requested_seed = settings["limiter"].get("sketch_seed")
        if requested_seed is not None and observed_config.get("sketch_seed") != requested_seed:
            raise TrialError("attached penalty-sketch seed differs from configuration")


def protpen_table_settings(evidence):
    entries = evidence.get("maps", {}).get("rl_protpen_tcfg", {}).get("entries", [])
    if len(entries) != 1:
        raise TrialError("evidence lacks protected penalty table configuration")
    value = entries[0]["value"]
    if isinstance(value, dict):
        return {key: int(str(value[key]), 0) for key in ("buckets", "ways", "seed", "seed_high")}
    raw = bytes(int(byte, 16) if isinstance(byte, str) else byte for byte in value)
    if len(raw) != 24:
        raise TrialError("invalid protected penalty table configuration ABI")
    return dict(zip(("buckets", "ways", "seed", "seed_high"), struct.unpack("=IIQQ", raw)))


def protpen_table_seed_high(seed):
    value = (seed + 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF
    value = ((value ^ (value >> 30)) * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
    value = ((value ^ (value >> 27)) * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
    return value ^ (value >> 31)


def check_protpen_table_evidence(settings, evidence):
    table_settings = protpen_table_settings(evidence)
    limiter = settings["limiter"]
    if (
        table_settings["buckets"] != limiter.get("protpen_table_buckets", 0)
        or (
            table_settings["buckets"]
            and table_settings["ways"] != limiter.get("protpen_table_ways", 4)
        )
        or (
            limiter.get("protpen_table_seed") is not None
            and (
                table_settings["seed"] != limiter["protpen_table_seed"]
                or table_settings["seed_high"]
                != protpen_table_seed_high(limiter["protpen_table_seed"])
            )
        )
    ):
        raise TrialError("victim protected penalty table differs from trial configuration")
