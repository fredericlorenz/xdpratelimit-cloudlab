"""Run and verify sender-validation trials."""

import json
import struct
import sys

from trial_remote import REPOSITORY_ROOT, TrialError, capture_evidence, write_json

VALIDATION_VERIFIER = REPOSITORY_ROOT / "scripts/verify_sender_validation.py"


def auth_enabled(evidence):
    entries = evidence.get("maps", {}).get("rl_auth_cfg", {}).get("entries", [])
    if len(entries) != 1:
        return False
    value = entries[0]["value"]
    if isinstance(value, dict):
        return int(str(value.get("enabled", 0)), 0) == 1
    raw = bytes(int(byte, 16) if isinstance(byte, str) else byte for byte in value)
    return len(raw) == 24 and struct.unpack("=QQIHH", raw)[-1] == 1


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


def run_validation_trial(controller, settings, trial_id, work_dir, remote_dir):
    scenario, transcript, evidence = run_validation_experiment(
        controller, settings, trial_id, work_dir, remote_dir
    )
    verification = work_dir / "verification.json"
    result = verify_validation(controller, scenario, transcript, evidence, verification)
    if result.returncode:
        raise TrialError("sender-validation verification failed")
    return json.loads(verification.read_text(encoding="utf-8"))


def check_validation_evidence(settings, evidence):
    if settings["limiter"].get("validate_senders", False) != auth_enabled(evidence):
        raise TrialError("victim sender-validation setting differs from trial configuration")
