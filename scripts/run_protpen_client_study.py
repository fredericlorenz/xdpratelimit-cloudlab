#!/usr/bin/env python3
"""Run one bounded CloudLab client-service arm with paced source churn."""

import argparse
import json
import secrets
import shlex
import subprocess
import sys
import time
from pathlib import Path

from protpen_table_clients import compare
from protpen_table_clients import load_config as load_clients
from run_protpen_table_live_nic import load_limiter_config
from run_protpen_table_live_workload import load_config as load_pressure
from trial_remote import text_sha256

ROOT = Path(__file__).resolve().parents[1]
CONFIG = ROOT / "configs/cloudlab/mlx5/mitigations"
REPO = "/local/repository"
REMOTE_CONFIG = f"{REPO}/configs/cloudlab/mlx5/mitigations"
ARMS = ("clients-lru", "clients-table", "clients-sketch")
STUDY_FILES = (
    "scripts/run_protpen_client_study.py",
    "scripts/protpen_table_clients.py",
    "scripts/run_protpen_table_live_nic.py",
    "scripts/run_protpen_table_live_workload.py",
    "scripts/remote/protpen_table_sender.py",
    "configs/cloudlab/mlx5/mitigations/protpen-table-clients.yaml",
    "configs/cloudlab/mlx5/mitigations/protpen-table-client-pressure.yaml",
    "configs/cloudlab/mlx5/mitigations/protpen-table-live-limiter.yaml",
    "configs/cloudlab/mlx5/mitigations/protpen-table-live-nic.yaml",
)


def ssh(host, *arguments, check=True, timeout=180, cwd=None):
    command = shlex.join(map(str, arguments))
    if cwd:
        command = f"cd {shlex.quote(cwd)} && {command}"
    result = subprocess.run(
        ["ssh", "-o", "BatchMode=yes", host, command],
        check=False,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if check and result.returncode:
        raise RuntimeError(f"{host}: {result.stderr.strip() or command}")
    return result


def start(host, *arguments):
    return subprocess.Popen(
        ["ssh", "-o", "BatchMode=yes", host, shlex.join(map(str, arguments))],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


def ready(host, path, process):
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        if ssh(host, "test", "-f", path, check=False, timeout=5).returncode == 0:
            return
        if process.poll() is not None:
            _, error = process.communicate()
            raise RuntimeError(f"remote process exited before ready: {error.strip()}")
        time.sleep(0.25)
    raise TimeoutError(f"remote process did not become ready: {path}")


def finish(process):
    _, error = process.communicate(timeout=90)
    if process.returncode:
        raise RuntimeError(f"remote process failed: {error.strip()}")


def interface(host, address):
    links = json.loads(ssh(host, "ip", "-j", "-4", "addr", "show").stdout)
    names = [
        link["ifname"]
        for link in links
        if any(item.get("local") == address for item in link.get("addr_info", []))
    ]
    if len(names) != 1:
        raise ValueError(f"expected one experiment interface for {address}")
    return names[0]


def possible_cpus():
    value = ssh("cl-victim", "cat", "/sys/devices/system/cpu/possible").stdout.strip()
    return sum(int(part.split("-")[-1]) - int(part.split("-")[0]) + 1 for part in value.split(","))


def require_matching_sources():
    local = {path: text_sha256(ROOT / path) for path in STUDY_FILES}
    commits = set()
    for host in ("cl-victim", "cl-sender"):
        dirty = ssh(
            host, "git", "-C", REPO, "status", "--porcelain", "--untracked-files=no"
        ).stdout.strip()
        if dirty:
            raise ValueError(f"{host} has uncommitted changes in {REPO}")
        commits.add(ssh(host, "git", "-C", REPO, "rev-parse", "HEAD").stdout.strip())

        # Nodes check out LF files and text_sha256 hashes CRLF as LF, so plain sha256sum matches
        remote = {}
        for line in ssh(host, "sha256sum", *STUDY_FILES, cwd=REPO).stdout.splitlines():
            digest, path = line.split(maxsplit=1)
            remote[path] = digest
        for path in STUDY_FILES:
            if remote.get(path) != local[path]:
                raise ValueError(f"controller and {host} differ: {path}")

    if len(commits) != 1:
        raise ValueError("cl-victim and cl-sender run different commits")
    return commits.pop()


def limiter_arguments(expected, clients, victim_if, aliases, pin, validation):
    arguments = [
        "sudo",
        "./ratelimit",
        "--interface",
        victim_if,
        "--rate",
        expected["rate_pps"],
        "--burst",
        expected["burst"],
        "--entries",
        expected["entries_per_lru"] * possible_cpus(),
        "--key",
        "source",
        "--map-mode",
        "shared-local",
    ]

    for source in aliases:
        arguments += ["--client-source", source]
    if expected["buckets"]:
        arguments += [
            "--protpen-table-buckets",
            expected["buckets"],
            "--protpen-table-ways",
            expected["ways"],
        ]
    if expected["sketch_rows"]:
        arguments += [
            "--sketch-rows",
            expected["sketch_rows"],
            "--sketch-columns",
            expected["sketch_columns"],
        ]
    if validation:
        arguments += [
            "--validate-senders",
            "--validation-address",
            clients["victim_ip"],
            "--validation-port",
            clients["validation_port"],
            "--validation-pin",
            pin,
        ]
    return arguments


def send_pressure(pressure, sender_if, client_start, trial_id, sender):
    ssh(
        "cl-sender",
        "python3",
        "-c",
        "import sys,time; target=int(sys.argv[1])+10000000000; "
        "time.sleep(max(0,(target-time.monotonic_ns())/1e9))",
        client_start,
    )
    if sender.poll() is not None:
        finish(sender)

    tx = json.loads(
        ssh(
            "cl-sender",
            "sudo",
            "python3",
            f"{REPO}/scripts/remote/protpen_table_sender.py",
            "--binary",
            f"{REPO}/attacker/trafficgen/trafficgen",
            "--interface",
            sender_if,
            "--profile",
            "random",
            "--source",
            pressure["sender_ip"],
            "--destination",
            pressure["victim_ip"],
            "--keys",
            pressure["keys"],
            "--packets-per-key",
            pressure["packets_per_key"],
            "--rate",
            pressure["rate_pps"],
            "--port",
            pressure["destination_port"],
            "--workers",
            1,
        ).stdout
    )

    return {
        "kind": "protpen-table-paced-pressure",
        "trial_id": trial_id,
        "configuration": pressure,
        "sent": tx["sent"],
        "start_monotonic_ns": tx["start_monotonic_ns"],
        "end_monotonic_ns": tx["end_monotonic_ns"],
        "sender_pps": tx["sent"] * 1e9 / (tx["end_monotonic_ns"] - tx["start_monotonic_ns"]),
    }


def load_workload(condition):
    if condition.removesuffix("-validation") not in ARMS:
        raise ValueError("unsupported client condition")
    expected = load_limiter_config(CONFIG / "protpen-table-live-limiter.yaml", condition)
    clients, digest = load_clients(CONFIG / "protpen-table-clients.yaml")
    pressure = load_pressure(CONFIG / "protpen-table-client-pressure.yaml")
    if (
        pressure["profile"] != "random"
        or pressure["keys"] != 20000
        or pressure["packets_per_key"] != 1
        or pressure["rate_pps"] != 10000
        or pressure["victim_ip"] != clients["victim_ip"]
        or pressure["sender_ip"] != "10.77.0.2"
        or pressure["destination_port"] == clients["service_port"]
        or clients["duration_seconds"] != 30
    ):
        raise ValueError("unexpected lab workload")
    return expected, clients, digest, pressure


def start_measurement(condition, trial_id, remote_dir, validation, processes):
    nic = start(
        "cl-victim",
        "sudo",
        "python3",
        f"{REPO}/scripts/run_protpen_table_live_nic.py",
        f"{REMOTE_CONFIG}/protpen-table-live-nic.yaml",
        "--limiter-config",
        f"{REMOTE_CONFIG}/protpen-table-live-limiter.yaml",
        "--condition",
        condition,
        "--ready-file",
        f"{remote_dir}/nic.ready",
        "--output",
        f"{remote_dir}/nic.json",
    )
    processes.append(nic)
    ready("cl-victim", f"{remote_dir}/nic.ready", nic)

    receiver = start(
        "cl-victim",
        "python3",
        f"{REPO}/scripts/protpen_table_clients.py",
        "receive",
        f"{REMOTE_CONFIG}/protpen-table-clients.yaml",
        "--trial-id",
        trial_id,
        "--ready-file",
        f"{remote_dir}/receiver.ready",
        "--output",
        f"{remote_dir}/received.json",
    )
    processes.append(receiver)
    ready("cl-victim", f"{remote_dir}/receiver.ready", receiver)

    sender_args = [
        "python3",
        f"{REPO}/scripts/protpen_table_clients.py",
        "send",
        f"{REMOTE_CONFIG}/protpen-table-clients.yaml",
        "--trial-id",
        trial_id,
        "--ready-file",
        f"{remote_dir}/sender.ready",
        "--output",
        f"{remote_dir}/sent.json",
    ]
    if validation:
        sender_args.append("--validate")
    sender = start("cl-sender", *sender_args)
    processes.append(sender)
    ready("cl-sender", f"{remote_dir}/sender.ready", sender)
    return nic, receiver, sender


def collect_reports(remote_dir, output_dir):
    reports = {
        "sent": ("cl-sender", "cat"),
        "received": ("cl-victim", "cat"),
        "nic": ("cl-victim", "sudo cat"),
    }
    data = {}
    for name, (host, command) in reports.items():
        arguments = command.split() + [f"{remote_dir}/{name}.json"]
        document = json.loads(ssh(host, *arguments).stdout)
        (output_dir / f"{name}.json").write_text(json.dumps(document, indent=2) + "\n")
        data[name] = document
    return data


def stop_processes(processes):
    for process in processes:
        if process.poll() is None:
            process.terminate()
            try:
                process.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate()


def cleanup_lab(clients, pressure, aliases, victim_if, pin, remote_dir, acquired):
    cleanup_errors = []

    def cleanup(host, *arguments, **options):
        try:
            result = ssh(host, *arguments, check=False, **options)
            if result.returncode:
                cleanup_errors.append(f"{host}: {result.stderr.strip()}")
        except (OSError, subprocess.TimeoutExpired) as error:
            cleanup_errors.append(f"{host}: {error}")

    if "endpoint" in acquired:
        cleanup(
            "cl-victim",
            "bash",
            f"{REPO}/scripts/remote/echo_endpoint.sh",
            "stop",
            REPO,
            remote_dir,
            clients["victim_ip"],
            clients["validation_port"],
        )
    if "attached" in acquired:
        cleanup(
            "cl-victim",
            "sudo",
            "./ratelimit",
            "--interface",
            victim_if,
            "--detach",
            cwd=f"{REPO}/victim/ratelimit",
        )
    if "pin" in acquired:
        cleanup("cl-victim", "sudo", "rm", "-f", pin)

    if "aliases" in acquired:
        cleanup(
            "cl-sender",
            "bash",
            f"{REPO}/scripts/remote/sender_aliases.sh",
            "remove",
            pressure["sender_ip"],
            *aliases,
        )
    if "route" in acquired:
        cleanup("cl-victim", "sudo", "ip", "route", "del", "blackhole", "10.100.0.0/16")

    if cleanup_errors:
        message = "cleanup failed: " + "; ".join(cleanup_errors)
        if sys.exc_info()[0] is None:
            raise RuntimeError(message)
        print(message, file=sys.stderr)


def run(condition, output_dir):
    validation = condition.endswith("-validation")
    expected, clients, digest, pressure = load_workload(condition)
    commit = require_matching_sources()
    victim_if = interface("cl-victim", clients["victim_ip"])
    sender_if = interface("cl-sender", pressure["sender_ip"])
    trial_id = secrets.randbits(63) or 1
    remote_dir = f"/tmp/protpen-clients-{trial_id}"
    pin = f"/sys/fs/bpf/rl_auth_{trial_id}"
    output_dir.mkdir(parents=True)
    ssh("cl-victim", "mkdir", remote_dir)
    ssh("cl-sender", "mkdir", remote_dir)
    aliases = [client["source"] for client in clients["clients"]]
    processes = []
    acquired = set()

    try:
        if ssh("cl-victim", "ip", "-o", "route", "show", "exact", "10.100.0.0/16").stdout.strip():
            raise ValueError("victim already has a route for 10.100.0.0/16")
        ssh("cl-victim", "sudo", "ip", "route", "add", "blackhole", "10.100.0.0/16")
        acquired.add("route")

        ssh(
            "cl-sender",
            "bash",
            f"{REPO}/scripts/remote/sender_aliases.sh",
            "add",
            pressure["sender_ip"],
            *aliases,
        )
        acquired.add("aliases")

        arguments = limiter_arguments(expected, clients, victim_if, aliases, pin, validation)
        ssh("cl-victim", *arguments, cwd=f"{REPO}/victim/ratelimit")
        acquired.add("attached")
        if validation:
            acquired.add("pin")
            ssh(
                "cl-victim",
                "bash",
                f"{REPO}/scripts/remote/echo_endpoint.sh",
                "start",
                REPO,
                remote_dir,
                clients["victim_ip"],
                clients["validation_port"],
                pin,
            )
            acquired.add("endpoint")

        nic, receiver, sender = start_measurement(
            condition, trial_id, remote_dir, validation, processes
        )
        client_start = int(ssh("cl-sender", "cat", f"{remote_dir}/sender.ready").stdout)
        pressure_report = send_pressure(pressure, sender_if, client_start, trial_id, sender)
        for process in (sender, receiver, nic):
            finish(process)

        data = collect_reports(remote_dir, output_dir)
        (output_dir / "pressure.json").write_text(json.dumps(pressure_report, indent=2) + "\n")
        result = compare(
            clients, digest, data["sent"], data["received"], data["nic"], pressure=pressure_report
        )
        result["condition"] = condition
        result["repository_commit"] = commit
        result["map_bytes"] = data["nic"]["memory"]["total_bytes_memlock"]
        (output_dir / "service.json").write_text(json.dumps(result, indent=2) + "\n")
        return result
    finally:
        stop_processes(processes)
        cleanup_lab(clients, pressure, aliases, victim_if, pin, remote_dir, acquired)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--condition", required=True, choices=ARMS + tuple(f"{arm}-validation" for arm in ARMS)
    )
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    try:
        result = run(args.condition, args.output_dir)
        print(
            f"{args.output_dir}/service.json: "
            f"{len(result['pressure']['overlapping_seconds'])} pressure seconds checked"
        )
    except (
        OSError,
        ValueError,
        RuntimeError,
        TimeoutError,
        KeyError,
    ) as error:
        parser.exit(1, f"client study failed: {error}\n")


if __name__ == "__main__":
    main()
