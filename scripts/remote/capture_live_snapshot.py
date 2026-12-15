#!/usr/bin/env python3
"""Capture interface, driver and optional program-scoped XDP counters."""

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path
import re


def output(*command):
    return subprocess.check_output(command, text=True)


def interface_for(address):
    links = json.loads(output("ip", "-j", "-4", "address", "show"))
    matches = [
        link["ifname"]
        for link in links
        for info in link.get("addr_info", [])
        if info.get("local") == address
    ]
    if len(matches) != 1:
        raise ValueError(f"expected one interface for {address}, found {matches}")
    return matches[0]


def driver_stats(interface):
    result = {}
    for line in output("ethtool", "-S", interface).splitlines()[1:]:
        name, separator, value = line.strip().partition(":")
        if separator and value.strip().isdigit():
            result[name] = int(value)
    return result


def interface_stats(interface):
    root = Path("/sys/class/net") / interface / "statistics"
    return {
        path.name: int(path.read_text(encoding="ascii"))
        for path in root.iterdir()
        if path.is_file()
    }


def attached_program_id(interface):
    details = output("ip", "-details", "link", "show", "dev", interface)
    match = re.search(r"prog/xdp id (\d+)", details)
    if not match:
        raise ValueError(f"no XDP program is attached to {interface}")
    return int(match.group(1))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--address", required=True)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--repository", type=Path)
    args = parser.parse_args()
    interface = interface_for(args.address)
    link = json.loads(output("ip", "-s", "-j", "link", "show", "dev", interface))
    if len(link) != 1:
        raise ValueError("ip did not return exactly one interface")
    snapshot = {
        "schema_version": 1,
        "captured_monotonic_ns": time.monotonic_ns(),
        "interface": interface,
        "link": link[0],
        "interface_stats": interface_stats(interface),
        "driver_stats": driver_stats(interface),
    }
    if args.repository:
        sys.path.insert(0, str(args.repository / "victim/ratelimit"))
        from verify_attack import capture

        program_id = attached_program_id(interface)
        for attempt in range(3):
            try:
                snapshot["xdp_evidence"] = capture(program_id)
                break
            except ValueError as error:
                if (
                    str(error) != "configuration or traffic counters changed during capture"
                    or attempt == 2
                ):
                    raise
                time.sleep(0.05)
    args.output.write_text(json.dumps(snapshot, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
