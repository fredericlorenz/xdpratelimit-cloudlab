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

from experiment_config import LOCAL_LRU_MODES, fail, load_configuration
from trial_remote import (REPOSITORY_ROOT, RemoteController, TrialError,
                          attach_and_export, capture_evidence,
                          check_victim_routes, cleanup_remote_trial, detach,
                          prepare_nodes, remove_victim_routes, text_sha256,
                          verify_remote_sync, write_json)

UTC = timezone.utc  # noqa: UP017 - keep the controller compatible with Python 3.9/3.10
LOCAL_VERIFIER = REPOSITORY_ROOT / "victim/ratelimit/verify_attack.py"


def resolve_capacity(settings, possible_cpus):
    limiter = settings["limiter"]
    map_mode = limiter["map_mode"]
    affinity = settings["network"]["irq_affinity"]
    active_cpus = sorted(set(affinity["cpus"])) if affinity["enabled"] else None

    if map_mode in LOCAL_LRU_MODES:
        entries_per_lru = limiter["entries_per_lru"]
        max_entries = entries_per_lru * possible_cpus
        if max_entries > 0xffffffff:
            raise TrialError("derived map capacity exceeds the BPF 32-bit limit")
        effective = entries_per_lru * len(active_cpus) if active_cpus is not None else None
        return {
            "unit": "entries-per-cpu-lru",
            "requested_entries_per_lru": entries_per_lru,
            "possible_cpus": possible_cpus,
            "configured_active_cpus": active_cpus,
            "derived_max_entries": max_entries,
            "effective_active_capacity": effective,
        }

    max_entries = limiter["max_entries"]
    return {
        "unit": "max-entries",
        "requested_max_entries": max_entries,
        "possible_cpus": possible_cpus,
        "configured_active_cpus": active_cpus,
        "derived_max_entries": max_entries,
        "effective_active_capacity": max_entries,
    }


def traffic_arguments(settings, trial_id, rss_path, summary_path, repo, dry_run=False):
    network = settings["network"]
    traffic = settings["traffic"]
    return [
        "bash", f"{repo}/scripts/remote/run_traffic.sh",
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


def archive_trial_extras(work_dir, result_dir, manifest):
    result_dir.mkdir(parents=True, exist_ok=True)
    for source in work_dir.iterdir():
        if source.is_file() and not (result_dir / source.name).exists():
            shutil.copy2(source, result_dir / source.name)
    write_json(result_dir / "manifest.json", manifest)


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
    attached = False
    routes_owned = False

    try:
        check_victim_routes(controller, settings["network"]["blackhole_routes"])
        routes_owned = True
        prepare_nodes(controller, settings, remote_dir)
        attached = True
        attach_and_export(controller, settings, trial_id, remote_dir,
                          capacity["derived_max_entries"])
        rss_local = work_dir / "rss.conf"
        controller.download("victim", f"{remote_dir}/rss.conf", rss_local,
                            "download RSS configuration")
        controller.download("victim", f"{remote_dir}/victim-diagnostics.txt",
                            work_dir / "victim-diagnostics.txt", "download diagnostics")
        controller.upload("attacker", rss_local, f"{remote_dir}/rss.conf",
                          "upload RSS configuration")

        repo = controller.settings["remote_repository"]
        if settings["traffic"]["dry_run_first"]:
            controller.remote_command(
                "attacker",
                traffic_arguments(settings, trial_id, f"{remote_dir}/rss.conf", "",
                                  repo, True),
                "attack dry run",
            )
        attack_result = controller.remote_command(
            "attacker",
            traffic_arguments(settings, trial_id, f"{remote_dir}/rss.conf",
                              f"{remote_dir}/attack.json", repo),
            "execute attack",
        )
        (work_dir / "attacker.stdout.log").write_text(attack_result.stdout,
                                                       encoding="utf-8")
        (work_dir / "attacker.stderr.log").write_text(attack_result.stderr,
                                                       encoding="utf-8")

        capture_evidence(controller, settings, remote_dir)
        attack_local = work_dir / "attack.json"
        evidence_local = work_dir / "evidence.json"
        controller.download("attacker", f"{remote_dir}/attack.json", attack_local,
                            "download attack summary")
        controller.download("victim", f"{remote_dir}/evidence.json", evidence_local,
                            "download victim evidence")

        evidence = json.loads(evidence_local.read_text(encoding="utf-8"))
        try:
            actual_max_entries = evidence["maps"]["rl_state"]["info"]["max_entries"]
        except (KeyError, TypeError) as error:
            raise TrialError("evidence does not contain state-map capacity") from error
        capacity["actual_max_entries"] = actual_max_entries
        if actual_max_entries != capacity["derived_max_entries"]:
            raise TrialError("actual state-map capacity differs from the resolved capacity")

        expect = settings["verification"]["expect"]
        verify_result = controller.local([
            sys.executable, str(LOCAL_VERIFIER),
            "--summary", str(attack_local),
            "--evidence", str(evidence_local),
            "--expect", expect,
            "--results-dir", str(results_root.resolve()),
            "--result-name", experiment["name"],
        ], "verify trial", check=False)

        verification_local = result_dir / "verification.json"
        if not verification_local.is_file():
            raise TrialError("verifier did not create the canonical result archive")
        report = json.loads(verification_local.read_text(encoding="utf-8"))
        manifest["verification"] = report
        if verify_result.returncode:
            raise TrialError(f"verification did not produce expected outcome {expect}")
        manifest["status"] = "passed"

    except (OSError, ValueError, TrialError, subprocess.SubprocessError,
            json.JSONDecodeError) as error:
        manifest["status"] = "failed"
        manifest["error"] = str(error)

    finally:
        try:
            cleanup_errors = []
            if attached and settings["cleanup"]["detach"]:
                try:
                    result = detach(controller, settings)
                    if result.returncode:
                        cleanup_errors.append(
                            f"detach limiter exited with {result.returncode}")
                except (OSError, TrialError, subprocess.SubprocessError) as error:
                    cleanup_errors.append(f"detach limiter: {error}")
            if routes_owned:
                cleanup_errors.extend(remove_victim_routes(
                    controller, settings["network"]["blackhole_routes"]))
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--victim", required=True, help="victim management SSH destination")
    parser.add_argument("--attacker", required=True, help="attacker management SSH destination")
    parser.add_argument("--config", required=True, type=Path, help="YAML experiment definition")
    parser.add_argument("--plan", action="store_true",
                        help="validate and print expanded trials only")
    args = parser.parse_args()

    try:
        if args.victim == args.attacker:
            fail("victim and attacker SSH destinations must differ")
        controller_settings, experiments = load_configuration(args.config)
        if args.plan:
            print(json.dumps(experiments, indent=2))
            return 0

        results_root = Path(controller_settings["results_directory"])
        results_root.mkdir(parents=True, exist_ok=True)
        session = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
        log_path = results_root / f"orchestrator-{session}.log"
        controller = RemoteController(args.victim, args.attacker,
                                      controller_settings, log_path)
        commit, hashes, possible_cpus = verify_remote_sync(controller)

        failures = []
        for number, experiment in enumerate(experiments, 1):
            print(f"[{number}/{len(experiments)}] {experiment['name']}", flush=True)
            passed, result_dir = run_one_trial(controller, experiment, commit, hashes,
                                               possible_cpus, results_root)
            print(f"  {'PASS' if passed else 'FAIL'}: {result_dir}", flush=True)
            if not passed:
                failures.append(experiment["name"])
                if not controller_settings["continue_on_failure"]:
                    break

        if failures:
            raise TrialError("failed experiments: " + ", ".join(failures))
        return 0

    except (OSError, ValueError, TrialError, subprocess.SubprocessError,
            json.JSONDecodeError) as error:
        parser.exit(1, f"ERROR: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
