#!/usr/bin/env python3
"""Build, test and describe one remote experiment checkout."""

import argparse
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

FILES = [
    "attacker/trafficgen/trafficgen",
    "attacker/trafficgen/extract_rss.py",
    "attacker/trafficgen/analyze_timing.py",
    "victim/ratelimit/ratelimit",
    "victim/ratelimit/ratelimit.bpf.o",
    "victim/ratelimit/ratelimit_sketch.bpf.o",
    "victim/ratelimit/ratelimit_bench.c",
    "victim/ratelimit/echo_endpoint.py",
    "victim/ratelimit/sender_validation.py",
    "victim/ratelimit/sender_validation_experiment.py",
    "victim/ratelimit/verify_attack.py",
    "victim/ratelimit/verify_timing.py",
    "scripts/limiter_capacity.py",
    "scripts/trial_remote.py",
    "scripts/remote/common.sh",
    "scripts/remote/prepare_victim.sh",
    "scripts/remote/prepare_attacker.sh",
    "scripts/remote/netem_experiment.sh",
    "scripts/remote/attach_limiter.sh",
    "scripts/remote/echo_endpoint.sh",
    "scripts/remote/sender_aliases.sh",
    "scripts/remote/run_traffic.sh",
    "scripts/remote/run_timing.sh",
    "scripts/remote/run_replay.sh",
    "scripts/remote/background_load.sh",
    "scripts/remote/cpu_idle.sh",
    "scripts/remote/timing_snapshot.py",
    "scripts/remote/stop_trial_senders.sh",
    "scripts/remote/run_live_contention.sh",
    "scripts/remote/capture_live_snapshot.py",
    "scripts/remote/capture_evidence.py",
    "scripts/remote/capture_evidence.sh",
    "scripts/remote/detach_limiter.sh",
    "scripts/remote/preflight.py",
]
BINARY_FILES = {
    "attacker/trafficgen/trafficgen",
    "victim/ratelimit/ratelimit",
    "victim/ratelimit/ratelimit.bpf.o",
    "victim/ratelimit/ratelimit_sketch.bpf.o",
}


def no_key_files(repository):
    trafficgen = repository / "attacker/trafficgen"
    paths = [trafficgen / "no_key.py", *sorted((trafficgen / "no_key_attack").glob("*.py"))]

    return [path.relative_to(repository).as_posix() for path in paths]


def run(*arguments, cwd=None):
    subprocess.run(arguments, cwd=cwd, check=True)


def output(*arguments):
    return subprocess.check_output(arguments, text=True).strip()


def artifact_sha256(path, binary):
    content = path.read_bytes()
    if not binary:
        content = content.replace(b"\r\n", b"\n")
    return hashlib.sha256(content).hexdigest()


def cpu_list_count(value):
    count = 0
    for item in value.strip().split(","):
        bounds = item.split("-", 1)
        first = int(bounds[0])
        last = int(bounds[-1])
        if first < 0 or last < first:
            raise ValueError(f"invalid CPU range: {item}")
        count += last - first + 1
    return count


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", required=True, type=Path)
    parser.add_argument("--require-setup-ready", action="store_true")
    parser.add_argument("--build", action="store_true")
    parser.add_argument("--run-tests", action="store_true")
    args = parser.parse_args()
    repo = args.repository

    if not (repo / ".git").exists():
        parser.error(f"not a Git checkout: {repo}")

    if args.require_setup_ready:
        status = Path("/local/cloudlab-setup.status").read_text(encoding="utf-8").strip()
        if status != "ready":
            parser.error(f"CloudLab setup is not ready: {status!r}")

    if args.build:
        # The other project members must be able to rebuild over these outputs
        os.umask(0o002)
        run("make", "-B", "-C", repo / "victim/ratelimit")
        run("make", "-B", "-C", repo / "attacker/trafficgen")

    if args.run_tests:
        run("make", "check", cwd=repo / "attacker/trafficgen")
        run(
            sys.executable,
            "-m",
            "unittest",
            "discover",
            "-s",
            "tests",
            "-p",
            "test_*.py",
            "-q",
            cwd=repo / "attacker/trafficgen",
        )
        run(
            sys.executable,
            "-m",
            "unittest",
            "discover",
            "-s",
            "tests",
            "-p",
            "test_*.py",
            "-q",
            cwd=repo / "victim/ratelimit",
        )

    result = {
        "commit": output("git", "-C", repo, "rev-parse", "HEAD"),
        "dirty": output("git", "-C", repo, "status", "--porcelain"),
        "possible_cpus": cpu_list_count(
            Path("/sys/devices/system/cpu/possible").read_text(encoding="ascii")
        ),
        "sha256": {},
    }

    for relative in [*FILES, *no_key_files(repo)]:
        result["sha256"][relative] = artifact_sha256(repo / relative, relative in BINARY_FILES)
    print(json.dumps(result))


if __name__ == "__main__":
    main()
