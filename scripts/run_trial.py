#!/usr/bin/env python3
"""Run one or more verified RSS/LRU experiments over management SSH."""

import argparse
import json
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

import yaml

from experiment_config import fail, load_configuration
from limiter_capacity import resolve_capacity
from trial_remote import (
    REPOSITORY_ROOT,
    RemoteController,
    TrialError,
    attach_and_export,
    capture_evidence,
    capture_live_snapshot,
    check_victim_routes,
    cleanup_remote_trial,
    configure_sender_aliases,
    detach,
    prepare_nodes,
    remove_victim_routes,
    text_sha256,
    verify_remote_sync,
    write_json,
)

UTC = timezone.utc  # noqa: UP017 - keep the controller compatible with Python 3.9/3.10
LOCAL_VERIFIER = REPOSITORY_ROOT / "victim/ratelimit/verify_attack.py"
VALIDATION_VERIFIER = REPOSITORY_ROOT / "scripts/verify_sender_validation.py"


class ValidationComplete(Exception):
    pass


class BenchmarkComplete(Exception):
    pass


def configuration_kind(path):
    document = yaml.safe_load(path.read_text(encoding="utf-8"))
    if isinstance(document, dict) and {"oracle", "workflow"} <= set(document):
        return "no-key"

    return "standard"


def no_key_arguments(args):
    arguments = [
        "--victim",
        args.victim,
        "--attacker",
        args.attacker,
        "--config",
        str(args.config),
    ]
    if args.allow_dirty:
        arguments.append("--allow-dirty")
    if args.plan:
        arguments.append("--plan")

    return arguments


def traffic_arguments(settings, trial_id, rss_path, summary_path, repo, dry_run=False):
    network = settings["network"]
    traffic = settings["traffic"]
    return [
        "bash",
        f"{repo}/scripts/remote/run_traffic.sh",
        repo,
        network["attacker_experiment_ip"],
        traffic["destination"],
        traffic["source"],
        traffic["key"],
        traffic["protocol"],
        traffic["keys"],
        traffic["packets_per_key"],
        traffic["rate_pps"],
        rss_path,
        traffic["source_port"],
        traffic["destination_port"],
        traffic["warmup_packets"],
        traffic["retry_packets"],
        traffic["deadline_ms"],
        trial_id,
        traffic["chaff"],
        "" if traffic["target_queue"] is None else traffic["target_queue"],
        int(dry_run),
        summary_path,
    ]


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


def write_prediction_rss(source, destination, transform):
    lines = source.read_text(encoding="utf-8").splitlines()
    transform_lines = [index for index, line in enumerate(lines) if line.startswith("xfrm=")]
    if len(transform_lines) != 1:
        raise TrialError("exported RSS config must contain exactly one xfrm field")
    lines[transform_lines[0]] = f"xfrm={transform}"
    destination.write_text("\n".join(lines) + "\n", encoding="utf-8")


def archive_trial_extras(work_dir, result_dir, manifest):
    result_dir.mkdir(parents=True, exist_ok=True)
    for source in work_dir.iterdir():
        if source.is_file() and not (result_dir / source.name).exists():
            shutil.copy2(source, result_dir / source.name)
    write_json(result_dir / "manifest.json", manifest)


def auth_enabled(evidence):
    entries = evidence.get("maps", {}).get("rl_auth_cfg", {}).get("entries", [])
    if len(entries) != 1:
        return False
    value = entries[0]["value"]
    if isinstance(value, dict):
        return int(str(value.get("enabled", 0)), 0) == 1
    raw = bytes(int(byte, 16) if isinstance(byte, str) else byte for byte in value)
    return len(raw) == 24 and struct.unpack("=QQIHH", raw)[-1] == 1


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


def control_echo_endpoint(controller, settings, trial_id, remote_dir, action, check=True):
    repo = controller.settings["remote_repository"]
    network = settings["network"]
    port = settings["traffic"]["destination_port"]
    command = [
        "bash",
        f"{repo}/scripts/remote/echo_endpoint.sh",
        action,
        repo,
        remote_dir,
        network["victim_experiment_ip"],
        port,
    ]
    if action == "start" and settings["limiter"].get("validate_senders", False):
        command.extend(
            (f"/sys/fs/bpf/rl_auth_{trial_id}", settings["limiter"]["validation_lifetime_seconds"])
        )
    return controller.remote_command("victim", command, f"{action} echo endpoint", check=check)


def validate_sender(controller, settings):
    """Prove target reachability before the audited packet sequence starts."""
    repo = controller.settings["remote_repository"]
    network = settings["network"]
    command = [
        "sudo",
        "python3",
        f"{repo}/victim/ratelimit/sender_validation.py",
        "--source",
        network["attacker_experiment_ip"],
        "--destination",
        network["victim_experiment_ip"],
        "--port",
        settings["traffic"]["destination_port"],
    ]
    controller.remote_command("attacker", command, "validate sender")


def validation_arguments(settings, trial_id, repo):
    validation = settings["validation"]
    network = settings["network"]
    limiter = settings["limiter"]
    arguments = [
        "sudo",
        "python3",
        f"{repo}/victim/ratelimit/sender_validation_experiment.py",
        "--mode",
        validation["mode"],
        "--destination",
        network["victim_experiment_ip"],
        "--port",
        settings["traffic"]["destination_port"],
        "--trial-id",
        trial_id,
        "--lifetime-seconds",
        limiter["validation_lifetime_seconds"],
        "--pace-ms",
        validation.get("pace_ms", 100),
        "--pace-us",
        validation.get("pace_us", 0),
    ]
    for source in validation["sources"]:
        arguments.extend(("--source", source))
    for option in ("packets", "samples"):
        if option in validation:
            arguments.extend((f"--{option}", validation[option]))
    return arguments


def run_validation_experiment(controller, settings, trial_id, work_dir, remote_dir):
    validation = settings["validation"]
    transcript = work_dir / "validation.json"
    scenario = work_dir / "scenario.json"
    scenario_value = {
        **validation,
        "trial_id": trial_id,
        "validation_pps": settings["limiter"]["validation_pps"],
        "validation_burst": settings["limiter"]["validation_burst"],
    }
    write_json(scenario, scenario_value)

    if validation["mode"] == "hot-path":
        repo = controller.settings["remote_repository"]
        controller.remote_command(
            "victim",
            ["make", "-C", f"{repo}/victim/ratelimit", "benchmark"],
            "build established-source benchmark",
        )
        result = controller.remote_command(
            "victim",
            [
                "sudo",
                "taskset",
                "-c",
                "0",
                f"{repo}/victim/ratelimit/ratelimit_bench",
                f"{repo}/victim/ratelimit/ratelimit.bpf.o",
                validation["repeat"],
                validation["rounds"],
            ],
            "run established-source benchmark",
        )
        transcript.write_text(result.stdout, encoding="utf-8")
        return scenario, transcript, None

    result = controller.remote_command(
        "attacker",
        validation_arguments(settings, trial_id, controller.settings["remote_repository"]),
        "run validation traffic",
    )
    transcript.write_text(result.stdout, encoding="utf-8")
    capture_evidence(controller, settings, remote_dir)
    evidence = work_dir / "evidence.json"
    controller.download(
        "victim", f"{remote_dir}/evidence.json", evidence, "download validation evidence"
    )
    return scenario, transcript, evidence


def verify_validation(controller, scenario, transcript, evidence, output):
    command = [
        sys.executable,
        str(VALIDATION_VERIFIER),
        "--scenario",
        str(scenario),
        "--transcript",
        str(transcript),
        "--output",
        str(output),
    ]
    if evidence is not None:
        command.extend(("--evidence", str(evidence)))
    return controller.local(command, "verify sender-validation evidence", check=False)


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


def run_one_trial(controller, experiment, commit, hashes, possible_cpus, results_root):
    settings = experiment["settings"]
    trial_id = time.time_ns()
    result_dir = results_root / f"{experiment['name']}-{trial_id}"
    if result_dir.exists():
        raise TrialError(f"result directory already exists: {result_dir}")
    work_dir = Path(tempfile.mkdtemp(prefix=f"xdp-rss-{trial_id}-"))
    remote_dir = f"{controller.settings['remote_trial_root'].rstrip('/')}/{trial_id}"
    capacity = resolve_capacity(settings, possible_cpus)
    manifest = {
        "version": 1,
        "name": experiment["name"],
        "trial_id": trial_id,
        "created_utc": datetime.now(UTC).isoformat(),
        "victim": controller.hosts["victim"],
        "attacker": controller.hosts["attacker"],
        "repository_commit": commit,
        "artifact_sha256": hashes,
        "settings": settings,
        "capacity": capacity,
        "remote_trial_dir": remote_dir,
        "status": "running",
    }
    write_json(work_dir / "settings.json", settings)
    attached = False
    endpoint_started = False
    aliases_configured = False
    routes_owned = False

    try:
        if "benchmark" in settings:
            report = run_sketch_benchmark(controller, settings, work_dir)
            manifest["verification"] = report
            if not report["valid"]:
                raise TrialError("penalty-sketch benchmark verification failed")
            manifest["status"] = "passed"
            raise BenchmarkComplete

        if settings.get("validation", {}).get("mode") == "hot-path":
            scenario, transcript, evidence = run_validation_experiment(
                controller, settings, trial_id, work_dir, remote_dir
            )
            verification = work_dir / "verification.json"
            result = verify_validation(controller, scenario, transcript, evidence, verification)
            if result.returncode:
                raise TrialError("sender-validation verification failed")
            manifest["verification"] = json.loads(verification.read_text(encoding="utf-8"))
            manifest["status"] = "passed"
            raise ValidationComplete

        check_victim_routes(controller, settings["network"]["blackhole_routes"])
        routes_owned = True
        live_contention = "live_contention" in settings
        prepare_nodes(controller, settings, remote_dir, install_blackholes=not live_contention)
        if "validation" in settings:
            configure_sender_aliases(controller, settings["network"], "add")
            aliases_configured = True
        attach_and_export(
            controller, settings, trial_id, remote_dir, capacity["derived_max_entries"]
        )
        attached = True
        if live_contention:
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
        if settings["traffic"].get("echo_endpoint", False) or settings["limiter"].get(
            "validate_senders", False
        ):
            control_echo_endpoint(controller, settings, trial_id, remote_dir, "start")
            endpoint_started = True
        rss_local = work_dir / "rss.conf"
        controller.download(
            "victim", f"{remote_dir}/rss.conf", rss_local, "download RSS configuration"
        )
        controller.download(
            "victim",
            f"{remote_dir}/victim-diagnostics.txt",
            work_dir / "victim-diagnostics.txt",
            "download diagnostics",
        )
        controller.download(
            "victim",
            f"{remote_dir}/network-setup.txt",
            work_dir / "network-setup.txt",
            "download network setup",
        )
        rss_remote_path = f"{remote_dir}/rss.conf"
        prediction_transform = settings["traffic"].get("prediction_transform")
        if prediction_transform is None:
            controller.upload("attacker", rss_local, rss_remote_path, "upload RSS configuration")
        else:
            prediction_rss = work_dir / "rss-prediction.conf"
            write_prediction_rss(rss_local, prediction_rss, prediction_transform)
            rss_remote_path = f"{remote_dir}/rss-prediction.conf"
            controller.upload(
                "attacker", prediction_rss, rss_remote_path, "upload RSS prediction configuration"
            )

        repo = controller.settings["remote_repository"]
        if "validation" in settings:
            scenario, transcript, evidence = run_validation_experiment(
                controller, settings, trial_id, work_dir, remote_dir
            )
            verification = work_dir / "verification.json"
            result = verify_validation(controller, scenario, transcript, evidence, verification)
            if result.returncode:
                raise TrialError("sender-validation verification failed")
            manifest["verification"] = json.loads(verification.read_text(encoding="utf-8"))
            manifest["status"] = "passed"
            raise ValidationComplete

        if "live_contention" in settings:
            report = run_live_contention(
                controller, settings, remote_dir, rss_remote_path, work_dir
            )
            manifest["verification"] = report
            manifest["status"] = "passed"
            raise ValidationComplete

        if settings["traffic"]["dry_run_first"]:
            controller.remote_command(
                "attacker",
                traffic_arguments(settings, trial_id, rss_remote_path, "", repo, True),
                "attack dry run",
            )
        if settings["limiter"].get("validate_senders", False):
            validate_sender(controller, settings)
        attack_result = controller.remote_command(
            "attacker",
            traffic_arguments(
                settings, trial_id, rss_remote_path, f"{remote_dir}/attack.json", repo
            ),
            "execute attack",
        )
        (work_dir / "attacker.stdout.log").write_text(attack_result.stdout, encoding="utf-8")
        (work_dir / "attacker.stderr.log").write_text(attack_result.stderr, encoding="utf-8")

        capture_evidence(controller, settings, remote_dir)
        attack_local = work_dir / "attack.json"
        evidence_local = work_dir / "evidence.json"
        controller.download(
            "attacker", f"{remote_dir}/attack.json", attack_local, "download attack summary"
        )
        controller.download(
            "victim", f"{remote_dir}/evidence.json", evidence_local, "download victim evidence"
        )

        evidence = json.loads(evidence_local.read_text(encoding="utf-8"))
        if settings["limiter"].get("validate_senders", False) != auth_enabled(evidence):
            raise TrialError("victim sender-validation setting differs from trial configuration")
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
        try:
            actual_max_entries = evidence["maps"]["rl_state"]["info"]["max_entries"]
        except (KeyError, TypeError) as error:
            raise TrialError("evidence does not contain state-map capacity") from error
        capacity["actual_max_entries"] = actual_max_entries
        if actual_max_entries != capacity["derived_max_entries"]:
            raise TrialError("actual state-map capacity differs from the resolved capacity")

        budget = settings["verification"].get("map_memory_budget_bytes")
        measured = evidence.get("total_bytes_memlock")
        capacity["total_bytes_memlock"] = measured
        if budget is not None:
            if type(measured) is not int or measured <= 0:
                raise TrialError("evidence lacks measured map memory")
            if measured > budget or 105 * measured < 100 * budget:
                raise TrialError(f"map charge {measured} is outside the 5% band below {budget}")

        expect = settings["verification"]["expect"]
        verify_result = controller.local(
            [
                sys.executable,
                str(LOCAL_VERIFIER),
                "--summary",
                str(attack_local),
                "--evidence",
                str(evidence_local),
                "--expect",
                expect,
                "--results-dir",
                str(results_root.resolve()),
                "--result-name",
                experiment["name"],
            ],
            "verify trial",
            check=False,
        )

        verification_local = result_dir / "verification.json"
        if not verification_local.is_file():
            raise TrialError("verifier did not create the canonical result archive")
        report = json.loads(verification_local.read_text(encoding="utf-8"))
        manifest["verification"] = report
        if verify_result.returncode:
            raise TrialError(f"verification did not produce expected outcome {expect}")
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
        manifest["status"] = "passed"

    except (ValidationComplete, BenchmarkComplete):
        pass
    except (
        OSError,
        ValueError,
        TrialError,
        subprocess.SubprocessError,
        json.JSONDecodeError,
    ) as error:
        manifest["status"] = "failed"
        manifest["error"] = str(error)

    finally:
        try:
            cleanup_errors = []
            if endpoint_started:
                try:
                    result = control_echo_endpoint(
                        controller, settings, trial_id, remote_dir, "stop", check=False
                    )
                    if result.returncode:
                        cleanup_errors.append(
                            f"stop validation endpoint exited with {result.returncode}"
                        )
                except (OSError, TrialError, subprocess.SubprocessError) as error:
                    cleanup_errors.append(f"stop validation endpoint: {error}")
            if attached and settings["cleanup"]["detach"]:
                try:
                    result = detach(
                        controller,
                        settings,
                        trial_id if settings["limiter"].get("validate_senders", False) else None,
                    )
                    if result.returncode:
                        cleanup_errors.append(f"detach limiter exited with {result.returncode}")
                except (OSError, TrialError, subprocess.SubprocessError) as error:
                    cleanup_errors.append(f"detach limiter: {error}")
            if aliases_configured:
                try:
                    result = configure_sender_aliases(controller, settings["network"], "remove")
                    if result.returncode:
                        cleanup_errors.append("remove sender aliases failed")
                except (OSError, TrialError, subprocess.SubprocessError) as error:
                    cleanup_errors.append(f"remove sender aliases: {error}")
            if routes_owned:
                cleanup_errors.extend(
                    remove_victim_routes(controller, settings["network"]["blackhole_routes"])
                )
            if cleanup_errors:
                manifest["status"] = "failed"
                manifest["cleanup_errors"] = cleanup_errors
            manifest["finished_utc"] = datetime.now(UTC).isoformat()
            archive_trial_extras(work_dir, result_dir, manifest)
            if manifest["status"] == "passed":
                cleanup_remote_trial(controller, remote_dir)
        finally:
            shutil.rmtree(work_dir, ignore_errors=True)

    return manifest["status"] == "passed", result_dir


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--victim", required=True, help="victim management SSH destination")
    parser.add_argument("--attacker", required=True, help="attacker management SSH destination")
    parser.add_argument("--config", required=True, type=Path, help="YAML experiment definition")
    parser.add_argument(
        "--allow-dirty", action="store_true", help="allow synchronized uncommitted remote files"
    )
    parser.add_argument(
        "--plan", action="store_true", help="validate and print expanded trials only"
    )
    args = parser.parse_args(argv)

    try:
        if args.victim == args.attacker:
            fail("victim and attacker SSH destinations must differ")
        if configuration_kind(args.config) == "no-key":
            from run_no_key_trial import main as run_no_key_main

            return run_no_key_main(no_key_arguments(args))

        controller_settings, experiments = load_configuration(args.config)
        if args.allow_dirty:
            controller_settings["require_clean"] = False
        if args.plan:
            print(json.dumps(experiments, indent=2))
            return 0

        results_root = Path(controller_settings["results_directory"])
        results_root.mkdir(parents=True, exist_ok=True)
        session = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
        log_path = results_root / f"orchestrator-{session}.log"
        controller = RemoteController(args.victim, args.attacker, controller_settings, log_path)
        commit, hashes, possible_cpus = verify_remote_sync(controller)

        failures = []
        for number, experiment in enumerate(experiments, 1):
            print(f"[{number}/{len(experiments)}] {experiment['name']}", flush=True)
            passed, result_dir = run_one_trial(
                controller, experiment, commit, hashes, possible_cpus, results_root
            )
            print(f"  {'PASS' if passed else 'FAIL'}: {result_dir}", flush=True)
            if not passed:
                failures.append(experiment["name"])
                if not controller_settings["continue_on_failure"]:
                    break

        if failures:
            raise TrialError("failed experiments: " + ", ".join(failures))
        return 0

    except (
        OSError,
        ValueError,
        TrialError,
        subprocess.SubprocessError,
        json.JSONDecodeError,
    ) as error:
        parser.exit(1, f"ERROR: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
