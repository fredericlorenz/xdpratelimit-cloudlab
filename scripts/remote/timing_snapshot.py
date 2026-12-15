#!/usr/bin/env python3
"""Print the victim's per-queue NIC receive counters and cpuidle state usage as JSON."""

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

# mlx5 names its per-channel counters rx<N>_packets, Intel drivers rx_queue_<N>_packets
QUEUE_COUNTER = re.compile(r"\s*rx(?:_queue_)?(\d+)_packets:\s*(\d+)\s*")


def experiment_interface(address):
    rows = json.loads(subprocess.check_output(["ip", "-j", "-4", "addr", "show"], text=True))
    for row in rows:
        if any(info.get("local") == address for info in row.get("addr_info", [])):
            return row["ifname"]
    raise SystemExit(f"no interface carries {address}")


def queue_packets(interface):
    output = subprocess.check_output(["sudo", "ethtool", "-S", interface], text=True)
    counters = {}
    for line in output.splitlines():
        match = QUEUE_COUNTER.fullmatch(line)
        if match:
            counters[match.group(1)] = int(match.group(2))
    return counters


def idle_states(cpus):
    states = []
    for cpu in cpus:
        for directory in sorted(Path(f"/sys/devices/system/cpu/cpu{cpu}/cpuidle").glob("state*")):
            values = {
                name: (directory / name).read_text(encoding="utf-8").strip()
                for name in ("name", "disable", "usage", "time")
            }
            states.append(
                {
                    "cpu": cpu,
                    "state": directory.name,
                    "name": values["name"],
                    "disabled": values["disable"] != "0",
                    "usage": int(values["usage"]),
                    "time_us": int(values["time"]),
                }
            )
    return states


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--address", required=True)
    parser.add_argument("--cpus", default="", help="comma-separated CPUs whose idle states to read")
    args = parser.parse_args()

    interface = experiment_interface(args.address)
    cpus = [int(cpu) for cpu in args.cpus.split(",") if cpu]
    json.dump(
        {
            "interface": interface,
            "rx_queue_packets": queue_packets(interface),
            "idle_states": idle_states(cpus),
        },
        sys.stdout,
    )
    print()


if __name__ == "__main__":
    main()
