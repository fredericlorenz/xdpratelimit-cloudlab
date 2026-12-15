#!/usr/bin/env python3
"""Run bounded benign traffic generators concurrently on the CloudLab sender."""

import argparse
import json
import re
import subprocess
import sys
import time

TX = re.compile(
    r"tx_complete: keys=(\d+) pkts_per_key=(\d+) sent=(\d+)/(\d+) "
    r"duration_ms=([\d.]+) rate_pps=([\d.]+)"
)


def run(args):
    if (
        args.source != "10.77.0.2"
        or args.destination != "10.77.0.1"
        or args.profile not in ("random", "probe")
        or not 1 <= args.workers <= 16
        or (args.profile == "random" and args.workers != 1)
        or not 1 <= args.keys <= 200000
        or not 1 <= args.packets_per_key <= 200000
        or not 0 <= args.rate <= 1000000
        or not 1024 <= args.port <= 65535
        or args.keys * args.packets_per_key * args.workers > 200000
    ):
        raise ValueError("workload exceeds the bounded CloudLab profile")
    processes = []
    started = time.monotonic_ns()
    try:
        for worker in range(args.workers):
            command = [
                args.binary,
                "--interface",
                args.interface,
                "--profile",
                args.profile,
                "--src",
                args.source,
                "--dst",
                args.destination,
                "--key",
                "source",
                "--proto",
                "udp",
                "--keys",
                str(args.keys),
                "--pkts-per-key",
                str(args.packets_per_key),
                "--rate",
                str(args.rate),
                "--dport",
                str(args.port),
                "--sport",
                str(50000 + 997 * worker),
            ]
            processes.append(
                subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            )
        samples = []
        for process in processes:
            output, error = process.communicate(timeout=150)
            match = TX.search(output)
            if process.returncode or not match:
                raise ValueError(f"traffic generator failed: {error[-300:]}")
            keys, packets, sent, intended = map(int, match.groups()[:4])
            if (
                keys != args.keys
                or packets != args.packets_per_key
                or sent != intended
                or intended != keys * packets
            ):
                raise ValueError("traffic generator sent an incomplete workload")
            samples.append({"sent": sent, "duration_ms": float(match[5])})
    finally:
        for process in processes:
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=5)
    ended = time.monotonic_ns()
    return {
        "sent": sum(item["sent"] for item in samples),
        "duration_ms": (ended - started) / 1e6,
        "start_monotonic_ns": started,
        "end_monotonic_ns": ended,
        "workers": samples,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True)
    parser.add_argument("--interface", required=True)
    parser.add_argument("--source", required=True)
    parser.add_argument("--destination", required=True)
    parser.add_argument("--profile", required=True)
    parser.add_argument("--keys", type=int, required=True)
    parser.add_argument("--packets-per-key", type=int, required=True)
    parser.add_argument("--rate", type=int, required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--workers", type=int, required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(run(args)))
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        parser.exit(1, f"sender workload failed: {error}\n")


if __name__ == "__main__":
    main()
