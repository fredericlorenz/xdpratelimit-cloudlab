#!/usr/bin/env python3
"""Run verified no-key RSS/LRU experiments over management SSH, one trial per arm and seed."""

import argparse
import json
import shutil
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

from limiter_capacity import resolve_capacity
from no_key_config import load_no_key_runs
from no_key_ground_truth import ground_truth, summary_lines
from no_key_results import index_result_files, verify_victim_evidence, workflow_outcome
from no_key_stage_runner import download_if_present, execute_stage
from no_key_trial_setup import WORKFLOW_STAGES, command_for_stage
from trial_remote import (
    REPOSITORY_ROOT,
    RemoteController,
    TrialError,
    attach_and_export,
    capture_evidence,
    check_victim_routes,
    cleanup_remote_trial,
    configured_netem_points,
    control_netem,
    detach,
    prepare_nodes,
    remove_victim_routes,
    require_no_leftover_netem,
    route_drain_seconds,
    shell_join,
    stop_trial_senders,
    text_sha256,
    verify_remote_sync,
    write_json,
)

UTC = timezone.utc  # noqa: UP017 - retain compatibility with Python 3.9/3.10
ECHO_RECEIVE_BUFFER = 4 << 20
CONTROLLER_FILES = (
    "scripts/run_no_key_trial.py",
    "scripts/no_key_config.py",
    "scripts/no_key_ground_truth.py",
    "scripts/no_key_results.py",
    "scripts/no_key_stage_runner.py",
    "scripts/no_key_trial_setup.py",
    "scripts/trial_remote.py",
)


def trial_settings(config):
    settings = {name: config[name] for name in ("network", "limiter")}
    settings["rss"] = dict(config["rss"])
    if settings["rss"].pop("key") == "seeded":
        settings["rss"]["key_seed"] = config["workflow"]["seed"]
    settings["traffic"] = {"destination_port": config["oracle"]["destination_port"]}
    settings["verification"] = {"drain_seconds": 0}
    return settings


def controller_source_state():
    return {
        "commit": subprocess.check_output(
            ["git", "-C", REPOSITORY_ROOT, "rev-parse", "HEAD"], text=True
        ).strip(),
        "tracked_changes": subprocess.check_output(
            ["git", "-C", REPOSITORY_ROOT, "status", "--porcelain"], text=True
        ).strip(),
        "sha256": {name: text_sha256(REPOSITORY_ROOT / name) for name in CONTROLLER_FILES},
    }


def check_channel_policy(controller, config):
    if config["network"]["allow_queue_reconfiguration"]:
        return

    repo = config["controller"]["remote_repository"]
    victim_ip = config["network"]["victim_experiment_ip"]
    script = (
        f"source {shell_join([f'{repo}/scripts/remote/common.sh'])}\n"
        f"iface=$(find_experiment_interface {shell_join([victim_ip])})\n"
        'ethtool -l "$iface" | awk \'/Current hardware settings:/ '
        '{current=1; next} current && $1 == "Combined:" {print $2; exit}\'\n'
    )
    result = controller.remote("victim", script, "check existing channels")
    current = result.stdout.strip()
    if not current.isdecimal():
        raise TrialError("could not read existing combined channel count")
    if int(current) != config["network"]["queue_count"]:
        raise TrialError("existing channel count differs from configured queue count")


def resolve_attacker_interface(controller, config):
    if config["oracle"]["interface"] != "auto":
        return

    repo = config["controller"]["remote_repository"]
    attacker_ip = config["network"]["attacker_experiment_ip"]
    script = (
        f"source {shell_join([f'{repo}/scripts/remote/common.sh'])}\n"
        f"find_experiment_interface {shell_join([attacker_ip])}\n"
    )
    result = controller.remote("attacker", script, "resolve attacker interface")
    interface = result.stdout.strip()
    if not interface or any(character.isspace() for character in interface):
        raise TrialError("could not resolve the attacker experiment interface")

    config["oracle"]["interface"] = interface


def control_echo(controller, config, remote_directory, action, check=True):
    repo = config["controller"]["remote_repository"]
    command = [
        "bash",
        f"{repo}/scripts/remote/echo_endpoint.sh",
        action,
        repo,
        remote_directory,
        config["network"]["victim_experiment_ip"],
        config["oracle"]["destination_port"],
        "",
        "",
        ECHO_RECEIVE_BUFFER,
    ]
    return controller.remote_command(
        "victim", command, f"{action} no-key echo endpoint", check=check
    )


def cleanup_trial(controller, config, settings, remote_directory, state):
    errors = []

    def attempt(label, action):
        try:
            result = action()
            if result.returncode:
                errors.append(f"{label} exited with {result.returncode}")
        except (OSError, TrialError, subprocess.SubprocessError) as error:
            errors.append(f"{label}: {error}")

    # Senders stop first, because removing a blackhole while chaff still arrives would send the
    # victim's replies out through its default (control) route
    senders_stopped = not state["senders_possible"]
    if state["senders_possible"]:
        failures = len(errors)
        attempt("stop trial senders", lambda: stop_trial_senders(controller, remote_directory))
        senders_stopped = len(errors) == failures

    if state["echo_started"]:
        attempt(
            "stop echo endpoint",
            lambda: control_echo(controller, config, remote_directory, "stop", check=False),
        )
    if state["attached"]:
        attempt("detach limiter", lambda: detach(controller, settings))
    for point in reversed(state["netem_points"]):
        attempt(
            f"restore {point} qdisc",
            lambda point=point: control_netem(
                controller, settings, remote_directory, point, "stop", check=False
            ),
        )
    if state["routes_owned"] and not senders_stopped:
        errors.append(
            "left victim blackhole routes installed because trial senders could not be "
            "confirmed stopped"
        )
    elif state["routes_owned"]:
        if state["senders_possible"]:
            time.sleep(route_drain_seconds(settings))
        errors.extend(remove_victim_routes(controller, config["network"]["blackhole_routes"]))

    return errors


def capture_and_verify(
    controller, config, settings, capacity, trial_id, remote_directory, result_directory
):
    capture_evidence(controller, settings, remote_directory)
    downloaded = download_if_present(
        controller, "victim", remote_directory, result_directory, "evidence.json"
    )
    if not downloaded:
        raise TrialError("victim evidence was not saved")

    evidence = json.loads((result_directory / "evidence.json").read_text(encoding="utf-8"))
    verification = verify_victim_evidence(evidence, config, capacity, trial_id)
    write_json(result_directory / "victim-verification.json", verification)
    if not verification["valid"]:
        raise TrialError(
            "victim evidence did not confirm the no-key reset: "
            + "; ".join(verification["failures"])
        )

    return verification


def run_trial(config, controller, preflight, result_directory, arm=None):
    trial_id = time.time_ns()
    remote_root = config["controller"]["remote_trial_root"].rstrip("/")
    remote_directory = f"{remote_root}/{trial_id}"
    settings = trial_settings(config)
    capacity = resolve_capacity(settings, preflight["possible_cpus"])
    manifest = {
        "version": 1,
        "kind": "no_key_trial",
        "arm": arm or config["workflow"]["mode"],
        "trial_id": trial_id,
        "created_utc": datetime.now(UTC).isoformat(),
        "status": "running",
        "settings": config,
        "remote_directory": remote_directory,
        "preflight": preflight,
        "capacity": capacity,
        "stages": {},
    }
    state = {
        "routes_owned": False,
        "attached": False,
        "echo_started": False,
        "senders_possible": False,
        "netem_points": [],
    }
    interrupted = False

    try:
        check_victim_routes(controller, config["network"]["blackhole_routes"])
        check_channel_policy(controller, config)
        require_no_leftover_netem(controller, settings, remote_directory)
        state["routes_owned"] = True

        prepare_nodes(controller, settings, remote_directory)
        # The start step records its ownership before it changes the qdisc
        for point in configured_netem_points(settings):
            state["netem_points"].append(point)
            control_netem(controller, settings, remote_directory, point, "start")
        resolve_attacker_interface(controller, config)
        attach_and_export(
            controller, settings, trial_id, remote_directory, capacity["derived_max_entries"]
        )
        state["attached"] = True

        for name in ("rss.conf", "victim-diagnostics.txt"):
            if not download_if_present(
                controller, "victim", remote_directory, result_directory, name
            ):
                raise TrialError(f"victim did not save {name}")

        control_echo(controller, config, remote_directory, "start")
        state["echo_started"] = True
        state["senders_possible"] = True
        for stage in WORKFLOW_STAGES[config["workflow"]["mode"]]:
            execute_stage(
                controller, config, remote_directory, result_directory, stage, manifest["stages"]
            )

        manifest["status"] = "executed"

    except KeyboardInterrupt:
        interrupted = True
        manifest["status"] = "failed"
        manifest["error"] = "KeyboardInterrupt"

    except (
        OSError,
        ValueError,
        KeyError,
        TrialError,
        subprocess.SubprocessError,
        json.JSONDecodeError,
    ) as error:
        manifest["status"] = "failed"
        manifest["error"] = str(error) or type(error).__name__

    finally:
        if state["attached"]:
            try:
                manifest["victim_verification"] = capture_and_verify(
                    controller,
                    config,
                    settings,
                    capacity,
                    trial_id,
                    remote_directory,
                    result_directory,
                )
            except (
                OSError,
                ValueError,
                KeyError,
                TrialError,
                subprocess.SubprocessError,
                json.JSONDecodeError,
            ) as error:
                manifest["status"] = "failed"
                manifest["evidence_error"] = str(error)

        cleanup_errors = cleanup_trial(controller, config, settings, remote_directory, state)
        if cleanup_errors:
            manifest["status"] = "failed"
            manifest["cleanup_errors"] = cleanup_errors

        if manifest["status"] == "executed":
            try:
                outcome = workflow_outcome(result_directory, config["workflow"]["mode"])
                manifest["workflow_outcome"] = outcome
                manifest["status"] = "passed" if outcome["outcome"] == "completed" else "failed"
            except (OSError, ValueError, KeyError, json.JSONDecodeError) as error:
                manifest["status"] = "failed"
                manifest["finalization_error"] = str(error)

        # Ground truth only evaluates the attack and never changes the trial status
        if (result_directory / "rss.conf").exists():
            try:
                write_json(result_directory / "ground-truth.json", ground_truth(result_directory))
            except (OSError, ValueError, KeyError, json.JSONDecodeError) as error:
                manifest["ground_truth_error"] = str(error)

        manifest["finished_utc"] = datetime.now(UTC).isoformat()
        manifest["result_files"] = index_result_files(result_directory)
        write_json(result_directory / "manifest.json", manifest)
        if manifest["status"] == "passed":
            cleanup_remote_trial(controller, remote_directory)

    # The trial is cleaned up and recorded, so the interruption can now stop the session
    if interrupted:
        raise KeyboardInterrupt

    return manifest["status"] == "passed"


def plan(config):
    mode = config["workflow"]["mode"]
    if mode not in WORKFLOW_STAGES:
        raise TrialError(f"no-key workflow {mode!r} is not integrated yet")

    return {
        "mode": mode,
        "seed": config["workflow"]["seed"],
        "attacker_stages": {
            stage: command_for_stage(config, "<trial-directory>", stage)
            for stage in WORKFLOW_STAGES[mode]
        },
        "rss_config_sent_to_attacker": False,
    }


def prepare_result_directory(arm, config, config_path):
    results_root = Path(config["controller"]["results_directory"])
    name = f"no-key-{arm}-seed-{config['workflow']['seed']}-{time.time_ns()}"
    result_directory = results_root / name
    result_directory.mkdir(parents=True, exist_ok=False)
    shutil.copyfile(config_path, result_directory / "input-config.yaml")
    write_json(result_directory / "config.json", config)
    write_json(result_directory / "controller-source.json", controller_source_state())
    return result_directory


def run_seed(args, run):
    """Run the trial of one arm and seed and return its result directory."""
    config = run["settings"]
    result_directory = prepare_result_directory(run["arm"], config, args.config)
    try:
        log_path = result_directory / "orchestrator.log"
        log_path.touch()
        controller = RemoteController(args.victim, args.attacker, config["controller"], log_path)
        commit, hashes, possible_cpus = verify_remote_sync(controller)
        preflight = {
            "commit": commit,
            "sha256": hashes,
            "possible_cpus": possible_cpus,
        }
        run_trial(config, controller, preflight, result_directory, run["arm"])

    except (
        OSError,
        ValueError,
        KeyError,
        TrialError,
        subprocess.SubprocessError,
        json.JSONDecodeError,
    ) as error:
        if not (result_directory / "manifest.json").exists():
            failure = {
                "version": 1,
                "kind": "no_key_trial",
                "arm": run["arm"],
                "status": "failed",
                "phase": "preflight",
                "error": str(error) or type(error).__name__,
                "settings": config,
                "result_files": index_result_files(result_directory),
            }
            write_json(result_directory / "manifest.json", failure)
        raise

    return result_directory


def report_trial(result_directory):
    manifest = json.loads((result_directory / "manifest.json").read_text(encoding="utf-8"))
    victim = manifest.get("victim_verification", {}).get("outcome", "unknown")
    workflow = manifest.get("workflow_outcome", {}).get("outcome", "unknown")
    passed = manifest["status"] == "passed"
    print(
        f"{'PASS' if passed else 'FAIL'}: victim={victim}, workflow={workflow}: {result_directory}",
        flush=True,
    )

    ground_truth_path = result_directory / "ground-truth.json"
    if ground_truth_path.exists():
        report = json.loads(ground_truth_path.read_text(encoding="utf-8"))
        print("\n".join(summary_lines(report)), flush=True)
    return manifest


def run_session(args, runs, results_root):
    """Run every arm and seed and record the session, stopping when a trial could leave state."""
    session = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    planned = [{"arm": run["arm"], "seed": run["settings"]["workflow"]["seed"]} for run in runs]
    records = []
    status = "running"

    try:
        for number, (run, trial) in enumerate(zip(runs, planned), 1):
            print(f"[{number}/{len(runs)}] {trial['arm']} seed {trial['seed']}", flush=True)
            result_directory = run_seed(args, run)
            manifest = report_trial(result_directory)
            records.append(
                {**trial, "status": manifest["status"], "result": result_directory.as_posix()}
            )

            # Leftover routes, qdiscs or senders would contaminate the next trial
            if manifest.get("cleanup_errors"):
                status = "stopped-after-cleanup-failure"
                print("stopping: cleanup failed, inspect both nodes", flush=True)
                break
        else:
            status = "completed"

    except KeyboardInterrupt:
        status = "interrupted"
        raise

    except (
        OSError,
        ValueError,
        KeyError,
        TrialError,
        subprocess.SubprocessError,
        json.JSONDecodeError,
    ):
        status = "stopped-after-error"
        raise

    finally:
        write_json(
            results_root / f"session-{session}.json",
            {
                "created_utc": datetime.now(UTC).isoformat(),
                "status": status,
                "planned_trials": planned,
                "trials": records,
            },
        )

    return status == "completed" and all(record["status"] == "passed" for record in records)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--victim", required=True)
    parser.add_argument("--attacker", required=True)
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--allow-dirty", action="store_true")
    parser.add_argument("--plan", action="store_true")
    args = parser.parse_args(argv)

    try:
        if args.victim == args.attacker:
            raise ValueError("victim and attacker SSH destinations must differ")
        runs = load_no_key_runs(args.config)
        if args.allow_dirty:
            for run in runs:
                run["settings"]["controller"]["require_clean"] = False
        if args.plan:
            print(
                json.dumps([{"arm": run["arm"], **plan(run["settings"])} for run in runs], indent=2)
            )
            return 0

        # Every run shares the controller section and therefore the results directory
        results_root = Path(runs[0]["settings"]["controller"]["results_directory"])
        results_root.mkdir(parents=True, exist_ok=True)
        passed = run_session(args, runs, results_root)
        return 0 if passed else 1

    except KeyboardInterrupt:
        parser.exit(130, "interrupted\n")

    except (
        OSError,
        ValueError,
        KeyError,
        TrialError,
        subprocess.SubprocessError,
        json.JSONDecodeError,
    ) as error:
        parser.exit(1, f"ERROR: {str(error) or type(error).__name__}\n")


if __name__ == "__main__":
    raise SystemExit(main())
