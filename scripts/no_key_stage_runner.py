"""Execute no-key stages and preserve their logs and artifacts."""

import json
import subprocess
from datetime import datetime, timezone

from no_key_trial_setup import STAGE_FILES, command_for_stage
from trial_remote import TrialError

UTC = timezone.utc  # noqa: UP017 - retain compatibility with Python 3.9/3.10


def text_output(value):
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")

    return value or ""


def download_if_present(controller, role, remote_directory, result_directory, name):
    remote_path = f"{remote_directory}/{name}"
    exists = controller.remote_command(
        role, ["test", "-f", remote_path], f"check {name}", check=False
    )
    if exists.returncode:
        return False

    controller.download(role, remote_path, result_directory / name, f"download {name}")
    return True


def validate_stage_artifacts(result_directory, stage):
    expected = {
        "profile": ("oracle-profile.json", "complete"),
        "direct": ("direct-replay.json", "complete"),
        "rank": ("rank-result.json", "complete"),
        "rank-replay": ("rank-replay.json", "complete"),
        "blind": ("blind-sweep.json", "complete"),
        "class-model": ("class-model-result.json", "validated"),
        "class-model-replay": ("class-model-replay.json", "complete"),
        "class-minimal": ("class-minimal.json", "complete"),
        "class-transfer": ("class-transfer.json", "complete"),
        "rank-generalization": ("rank-generalization.json", "complete"),
    }[stage]
    report_name, expected_status = expected
    report = json.loads((result_directory / report_name).read_text(encoding="utf-8"))
    if report.get("status") != expected_status:
        raise TrialError(f"{stage} reported status {report.get('status')!r}")

    if stage == "profile" and report.get("eviction_discovery", {}).get("status") != "complete":
        raise TrialError("bounded eviction search was inconclusive")


def execute_stage(controller, config, remote_directory, result_directory, stage, records):
    command = command_for_stage(config, remote_directory, stage)
    record = {
        "command": command,
        "started_utc": datetime.now(UTC).isoformat(),
    }
    records[stage] = record
    result = None

    try:
        result = controller.remote_command(
            "attacker",
            command,
            f"no-key {stage}",
            check=False,
            timeout=config["controller"]["command_timeout_seconds"],
        )
        stdout = result.stdout
        stderr = result.stderr
        record["exit_code"] = result.returncode
        record["timed_out"] = result.returncode == 124
    except subprocess.TimeoutExpired as error:
        stdout = error.stdout
        stderr = error.stderr
        record["exit_code"] = None
        record["timed_out"] = True

    record["finished_utc"] = datetime.now(UTC).isoformat()
    stdout = text_output(stdout)
    stderr = text_output(stderr)
    (result_directory / f"{stage}.stdout.log").write_text(stdout, encoding="utf-8")
    (result_directory / f"{stage}.stderr.log").write_text(stderr, encoding="utf-8")

    errors = []
    for name in STAGE_FILES[stage]:
        try:
            download_if_present(controller, "attacker", remote_directory, result_directory, name)
        except (OSError, TrialError, subprocess.SubprocessError) as error:
            errors.append(f"{name}: {error}")

    record["artifacts"] = [
        name for name in STAGE_FILES[stage] if (result_directory / name).is_file()
    ]
    if errors:
        record["download_errors"] = errors

    if result is None:
        raise TrialError(f"{stage} timed out; partial output and available artifacts were saved")
    if result.returncode:
        raise TrialError(f"{stage} failed with exit {result.returncode}: {stderr.strip()[-300:]}")
    if errors:
        raise TrialError(f"{stage} artifacts could not be downloaded: {errors}")

    missing = set(STAGE_FILES[stage]) - set(record["artifacts"])
    if missing:
        raise TrialError(f"{stage} did not save expected artifacts: {sorted(missing)}")

    validate_stage_artifacts(result_directory, stage)
    return record
