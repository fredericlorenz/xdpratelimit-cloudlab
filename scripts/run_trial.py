#!/usr/bin/env python3
"""Run one or more verified RSS/LRU experiments over management SSH."""

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

import yaml

from config_checks import fail
from experiment_config import load_configuration
from limiter_capacity import resolve_capacity
from run_trial_protected_state import (
    check_protpen_table_evidence,
    check_sketch_report,
    prepare_live_contention,
    run_live_contention,
    run_sketch_benchmark,
)
from run_trial_replay import build_schedule, execute_replay, verify_replay
from run_trial_sender_validation import (
    check_validation_evidence,
    control_echo_endpoint,
    run_validation_trial,
    validate_sender,
)
from run_trial_timing import (
    control_idle_states,
    execute_timing,
    receive_cpus,
    verify_timing_trial,
)
from trial_remote import (
    REPOSITORY_ROOT,
    RemoteController,
    TrialError,
    attach_and_export,
    capture_evidence,
    check_victim_routes,
    cleanup_remote_trial,
    configure_sender_aliases,
    configured_netem_points,
    control_netem,
    detach,
    prepare_nodes,
    remove_victim_routes,
    require_no_leftover_netem,
    require_victim_blackholes,
    route_drain_seconds,
    stop_trial_senders,
    verify_remote_sync,
    write_json,
)

UTC = timezone.utc  # noqa: UP017 - keep the controller compatible with Python 3.9/3.10
LOCAL_VERIFIER = REPOSITORY_ROOT / "victim/ratelimit/verify_attack.py"


class ValidationComplete(Exception):
    pass


class BenchmarkComplete(Exception):
    pass


def configuration_kind(path):
    document = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(document, dict):
        return "standard"

    # A no-key matrix keeps its trial sections under defaults
    sections = document.get("defaults") if "experiments" in document else document
    if isinstance(sections, dict) and {"oracle", "workflow"} <= set(sections):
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


# Optional attack settings with their sender flags and defaults. Defaults are not passed.
ATTACK_OPTIONS = (
    ("chaff_seed", "--flow-seed", 0),
    ("prefill_sources", "--prefill-sources", 0),
    ("prefill_packets_per_source", "--prefill-pkts", 1),
    ("during_packets", "--during-pkts", 0),
    ("cycles", "--cycles", 1),
    ("cycle_gap_ms", "--cycle-gap-ms", 0),
)


def attack_options(traffic):
    options = ["--interleave"] if traffic.get("interleave") else []
    for field, flag, default in ATTACK_OPTIONS:
        if traffic.get(field, default) != default:
            options += [flag, traffic[field]]
    return options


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
        traffic.get("packet_size", ""),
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
        *attack_options(traffic),
    ]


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


def transfer_setup_files(controller, settings, remote_dir, work_dir):
    rss_local = work_dir / "rss.conf"
    controller.download("victim", f"{remote_dir}/rss.conf", rss_local, "download RSS configuration")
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
    return rss_remote_path


def execute_attack(controller, settings, trial_id, remote_dir, rss_remote_path, work_dir):
    repo = controller.settings["remote_repository"]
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
        traffic_arguments(settings, trial_id, rss_remote_path, f"{remote_dir}/attack.json", repo),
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
    return attack_local, evidence_local


def check_attack_evidence(settings, evidence_local, capacity):
    evidence = json.loads(evidence_local.read_text(encoding="utf-8"))
    check_validation_evidence(settings, evidence)
    check_protpen_table_evidence(settings, evidence)
    try:
        actual_max_entries = evidence["maps"]["rl_state"]["info"]["max_entries"]
    except (KeyError, TypeError) as error:
        raise TrialError("evidence does not contain state-map capacity") from error
    capacity["actual_max_entries"] = actual_max_entries
    if actual_max_entries != capacity["derived_max_entries"]:
        raise TrialError("actual state-map capacity differs from the resolved capacity")

    budget = settings.get("verification", {}).get("map_memory_budget_bytes")
    measured = evidence.get("total_bytes_memlock")
    capacity["total_bytes_memlock"] = measured
    if budget is not None:
        if type(measured) is not int or measured <= 0:
            raise TrialError("evidence lacks measured map memory")
        if measured > budget or 105 * measured < 100 * budget:
            raise TrialError(f"map charge {measured} is outside the 5% band below {budget}")


def run_verifier(controller, experiment, attack_local, evidence_local, results_root, result_dir):
    expect = experiment["settings"]["verification"]["expect"]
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
    return report, verify_result.returncode


def cleanup_trial(controller, settings, trial_id, remote_dir, acquired):
    cleanup_errors = []
    senders_stopped = "senders" not in acquired
    # Senders stop first, because removing a blackhole while chaff still arrives would send the
    # victim's replies out through its default (control) route
    if "senders" in acquired:
        try:
            result = stop_trial_senders(controller, remote_dir)
            if result.returncode:
                cleanup_errors.append(f"stop trial senders exited with {result.returncode}")
            else:
                senders_stopped = True
        except (OSError, TrialError, subprocess.SubprocessError) as error:
            cleanup_errors.append(f"stop trial senders: {error}")

    if "endpoint" in acquired:
        try:
            result = control_echo_endpoint(
                controller, settings, trial_id, remote_dir, "stop", check=False
            )
            if result.returncode:
                cleanup_errors.append(f"stop validation endpoint exited with {result.returncode}")
        except (OSError, TrialError, subprocess.SubprocessError) as error:
            cleanup_errors.append(f"stop validation endpoint: {error}")

    if "idle-states" in acquired:
        try:
            result = control_idle_states(controller, settings, remote_dir, "stop", check=False)
            if result.returncode:
                cleanup_errors.append(f"restore idle states exited with {result.returncode}")
        except (OSError, TrialError, subprocess.SubprocessError) as error:
            cleanup_errors.append(f"restore idle states: {error}")

    if "attached" in acquired and settings["cleanup"]["detach"]:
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

    if "aliases" in acquired:
        try:
            result = configure_sender_aliases(controller, settings["network"], "remove")
            if result.returncode:
                cleanup_errors.append("remove sender aliases failed")
        except (OSError, TrialError, subprocess.SubprocessError) as error:
            cleanup_errors.append(f"remove sender aliases: {error}")

    for point in reversed(configured_netem_points(settings)):
        if f"netem-{point}" not in acquired:
            continue
        try:
            result = control_netem(controller, settings, remote_dir, point, "stop", check=False)
            if result.returncode:
                cleanup_errors.append(f"restore {point} qdisc exited with {result.returncode}")
        except (OSError, TrialError, subprocess.SubprocessError) as error:
            cleanup_errors.append(f"restore {point} qdisc: {error}")

    if "routes" in acquired and not senders_stopped:
        cleanup_errors.append(
            "left victim blackhole routes installed because trial senders could not be "
            "confirmed stopped"
        )
    elif "routes" in acquired:
        if "senders" in acquired:
            time.sleep(route_drain_seconds(settings))
        cleanup_errors.extend(
            remove_victim_routes(controller, settings["network"]["blackhole_routes"])
        )

    return cleanup_errors


def run_one_trial(
    controller, experiment, commit, hashes, possible_cpus, results_root, passed_runs=None
):
    """Run one trial. passed_runs maps each experiment entry to the result directories of its
    passed trials in this session, which replay trials rank."""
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
    acquired = set()

    try:
        if "benchmark" in settings:
            report = run_sketch_benchmark(controller, settings, work_dir)
            manifest["verification"] = report
            if not report["valid"]:
                raise TrialError("penalty-sketch benchmark verification failed")
            manifest["status"] = "passed"
            raise BenchmarkComplete

        if settings.get("validation", {}).get("mode") == "hot-path":
            manifest["verification"] = run_validation_trial(
                controller, settings, trial_id, work_dir, remote_dir
            )
            manifest["status"] = "passed"
            raise ValidationComplete

        # Ranking is local, so a pool without enough passed runs fails before any remote change
        if "replay" in settings:
            ranking_from = settings["replay"]["ranking_from"]
            build_schedule(
                controller, settings, (passed_runs or {}).get(ranking_from, []), work_dir
            )

        check_victim_routes(controller, settings["network"]["blackhole_routes"])
        require_no_leftover_netem(controller, settings, remote_dir)
        acquired.add("routes")
        live_contention = "live_contention" in settings
        prepare_nodes(controller, settings, remote_dir, install_blackholes=not live_contention)

        if "validation" in settings:
            configure_sender_aliases(controller, settings["network"], "add")
            acquired.add("aliases")

        # The start step records its ownership before it changes the qdisc
        for point in configured_netem_points(settings):
            acquired.add(f"netem-{point}")
            control_netem(controller, settings, remote_dir, point, "start")

        # Every timing trial also refuses idle states left disabled by an uncleaned trial
        if "timing" in settings and receive_cpus(settings):
            acquired.add("idle-states")
            control_idle_states(controller, settings, remote_dir, "start")

        attach_and_export(
            controller, settings, trial_id, remote_dir, capacity["derived_max_entries"]
        )
        if settings.get("timing", {}).get("attach_limiter", True):
            acquired.add("attached")

        if live_contention:
            prepare_live_contention(controller, settings)

        if (
            settings["traffic"].get("echo_endpoint", False)
            or settings["limiter"].get("validate_senders", False)
            or "timing" in settings
            or "replay" in settings
        ):
            control_echo_endpoint(controller, settings, trial_id, remote_dir, "start")
            acquired.add("endpoint")

        rss_remote_path = transfer_setup_files(controller, settings, remote_dir, work_dir)
        require_victim_blackholes(controller, settings["network"]["blackhole_routes"])
        acquired.add("senders")

        if "validation" in settings:
            manifest["verification"] = run_validation_trial(
                controller, settings, trial_id, work_dir, remote_dir
            )
            manifest["status"] = "passed"
            raise ValidationComplete

        if "live_contention" in settings:
            report = run_live_contention(
                controller, settings, remote_dir, rss_remote_path, work_dir
            )
            manifest["verification"] = report
            manifest["status"] = "passed"
            raise ValidationComplete

        if "replay" in settings:
            replay_local, evidence_local = execute_replay(
                controller, settings, remote_dir, work_dir
            )
            check_attack_evidence(settings, evidence_local, capacity)
            manifest["replay_verification"] = verify_replay(
                settings, trial_id, capacity, replay_local, evidence_local, work_dir
            )
            manifest["status"] = "passed"
            raise ValidationComplete

        if "timing" in settings:
            timing_local, evidence_local = execute_timing(
                controller, settings, remote_dir, rss_remote_path, work_dir
            )
            if evidence_local is not None:
                check_attack_evidence(settings, evidence_local, capacity)
            manifest.update(
                verify_timing_trial(controller, settings, timing_local, evidence_local, work_dir)
            )
            manifest["status"] = "passed"
            raise ValidationComplete

        attack_local, evidence_local = execute_attack(
            controller, settings, trial_id, remote_dir, rss_remote_path, work_dir
        )
        check_attack_evidence(settings, evidence_local, capacity)

        report, returncode = run_verifier(
            controller, experiment, attack_local, evidence_local, results_root, result_dir
        )
        manifest["verification"] = report
        if returncode:
            expect = settings["verification"]["expect"]
            raise TrialError(f"verification did not produce expected outcome {expect}")
        check_sketch_report(settings, report)
        manifest["status"] = "passed"

    except (ValidationComplete, BenchmarkComplete):
        pass
    except KeyboardInterrupt:
        manifest["status"] = "interrupted"
        manifest["error"] = "interrupted by user"
    except (
        OSError,
        ValueError,
        TrialError,
        subprocess.SubprocessError,
        json.JSONDecodeError,
    ) as error:
        manifest["status"] = "failed"
        manifest["error"] = str(error)
    except Exception as error:  # noqa: BLE001 - archive malformed results as failures
        manifest["status"] = "failed"
        manifest["error"] = f"{type(error).__name__}: {error}"

    finally:
        try:
            cleanup_errors = cleanup_trial(controller, settings, trial_id, remote_dir, acquired)
            if cleanup_errors:
                manifest["cleanup_errors"] = cleanup_errors
                if manifest["status"] != "interrupted":
                    manifest["status"] = "failed"
            manifest["finished_utc"] = datetime.now(UTC).isoformat()
            archive_trial_extras(work_dir, result_dir, manifest)
            if manifest["status"] == "passed":
                cleanup_remote_trial(controller, remote_dir)
        finally:
            shutil.rmtree(work_dir, ignore_errors=True)

    # The trial is cleaned up and archived, so the interruption can now stop the session
    if manifest["status"] == "interrupted":
        raise KeyboardInterrupt
    return manifest["status"] == "passed", result_dir


def session_record(name, passed, result_dir):
    """Summarize one trial from the reports archived in its result directory."""
    record = {"name": name, "passed": passed, "result_directory": str(result_dir)}
    for filename, key in (
        ("manifest.json", None),
        ("placement-verification.json", "placement_verification"),
        ("timing-analysis.json", "timing_analysis"),
        ("replay-verification.json", "replay_verification"),
        ("verification.json", "attack_verification"),
    ):
        path = result_dir / filename
        if not path.is_file():
            continue

        try:
            document = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            record.setdefault("unreadable_reports", []).append(f"{filename}: {error}")
            continue
        if key is None:
            if isinstance(document, dict) and document.get("cleanup_errors"):
                record["cleanup_errors"] = document["cleanup_errors"]
        else:
            record[key] = document
    return record


def timing_detail(record):
    replay = record.get("replay_verification")
    if isinstance(replay, dict):
        prefix = replay.get("selected_prefix_size")
        return f" ({replay.get('selection')} set: {replay.get('outcome')}, prefix={prefix})"

    analysis = record.get("timing_analysis")
    if not isinstance(analysis, dict):
        return ""
    auc = analysis.get("auc_same_greater")
    auc_text = "n/a" if auc is None else f"{auc:.3f}"
    return f" (effect={'yes' if analysis.get('effect_detected') else 'no'}, AUC={auc_text})"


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
        records = []
        passed_runs = {}
        status = "running"
        try:
            for number, experiment in enumerate(experiments, 1):
                print(f"[{number}/{len(experiments)}] {experiment['name']}", flush=True)
                passed, result_dir = run_one_trial(
                    controller,
                    experiment,
                    commit,
                    hashes,
                    possible_cpus,
                    results_root,
                    passed_runs,
                )
                record = session_record(experiment["name"], passed, result_dir)
                records.append(record)
                print(
                    f"  {'PASS' if passed else 'FAIL'}{timing_detail(record)}: {result_dir}",
                    flush=True,
                )
                if passed:
                    passed_runs.setdefault(experiment["experiment"], []).append(result_dir)
                    continue

                failures.append(experiment["name"])
                # Leftover routes, qdiscs or senders would contaminate later trials
                if record.get("cleanup_errors"):
                    status = "stopped-after-cleanup-failure"
                    print("  stopping: cleanup failed, inspect both nodes", flush=True)
                    break
                if not controller_settings["continue_on_failure"]:
                    status = "stopped-after-failure"
                    break
            if status == "running":
                status = "completed"
        except KeyboardInterrupt:
            status = "interrupted"
            raise
        finally:
            write_json(
                results_root / f"session-{session}.json",
                {
                    "created_utc": datetime.now(UTC).isoformat(),
                    "status": status,
                    "planned_experiments": len(experiments),
                    "experiments": records,
                    "failures": failures,
                },
            )

        if failures:
            raise TrialError("failed experiments: " + ", ".join(failures))
        return 0

    except KeyboardInterrupt:
        parser.exit(130, "Interrupted\n")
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
