#!/usr/bin/env python3
"""Measure one bounded lab workload against an already attached XDP limiter."""

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

import yaml

from run_protpen_table_live_nic import (
    PROTPEN_TABLE_STATS_FIELDS,
    difference,
    load_limiter_config,
    verify_limiter,
)


def load_config(path):
    config = yaml.safe_load(path.read_text(encoding="utf-8"))
    required = {
        "version",
        "kind",
        "victim_ip",
        "sender_ip",
        "profile",
        "keys",
        "packets_per_key",
        "rate_pps",
        "destination_port",
    }

    if (
        not isinstance(config, dict)
        or not required <= set(config)
        or set(config) - required - {"workers"}
    ):
        raise ValueError("invalid live workload fields")
    if config["version"] != 1 or config["kind"] != "protpen-table-live-workload":
        raise ValueError("unsupported live workload")
    if config["victim_ip"] != "10.77.0.1" or config["sender_ip"] != "10.77.0.2":
        raise ValueError("workload is restricted to the CloudLab experiment link")
    if config["profile"] not in ("random", "probe"):
        raise ValueError("profile must be random or probe")

    config.setdefault("workers", 1)
    if (
        type(config["workers"]) is not int
        or not 1 <= config["workers"] <= 16
        or (config["profile"] == "random" and config["workers"] != 1)
    ):
        raise ValueError("invalid worker count")

    for field, minimum, maximum in (
        ("keys", 1, 200000),
        ("packets_per_key", 1, 200000),
        ("rate_pps", 0, 1000000),
        ("destination_port", 1024, 65535),
    ):
        value = config[field]
        if type(value) is not int or not minimum <= value <= maximum:
            raise ValueError(f"invalid {field}")

    if config["keys"] * config["packets_per_key"] * config["workers"] > 200000:
        raise ValueError("workload exceeds 200000 packets")
    if config["rate_pps"] and (
        config["keys"] * config["packets_per_key"] / config["rate_pps"] > 120
    ):
        raise ValueError("paced workload exceeds 120 seconds")
    return config


def remote(host, arguments):
    result = subprocess.run(
        ["ssh", "-o", "BatchMode=yes", host, *map(str, arguments)],
        check=True,
        capture_output=True,
        text=True,
        timeout=180,
    )
    return result.stdout


def sender_interface(host, address):
    interfaces = json.loads(remote(host, ["ip", "-j", "-4", "addr", "show"]))
    matches = [
        item["ifname"]
        for item in interfaces
        if any(info.get("local") == address for info in item.get("addr_info", []))
    ]
    if len(matches) != 1:
        raise ValueError("sender experiment address must have one interface")
    return matches[0]


def run(config, expected, victim, sender, repository):
    nic_config = f"{repository}/configs/cloudlab/mlx5/mitigations/protpen-table-live-nic.yaml"
    nic_script = f"{repository}/scripts/run_protpen_table_live_nic.py"

    def capture():
        return json.loads(remote(victim, ["sudo", "python3", nic_script, nic_config, "--snapshot"]))

    interface = sender_interface(sender, config["sender_ip"])
    before = capture()
    verify_limiter(before, expected)

    command = [
        "sudo",
        "python3",
        f"{repository}/scripts/remote/protpen_table_sender.py",
        "--binary",
        f"{repository}/attacker/trafficgen/trafficgen",
        "--interface",
        interface,
        "--profile",
        config["profile"],
        "--source",
        config["sender_ip"],
        "--destination",
        config["victim_ip"],
        "--keys",
        config["keys"],
        "--packets-per-key",
        config["packets_per_key"],
        "--rate",
        config["rate_pps"],
        "--port",
        config["destination_port"],
        "--workers",
        config["workers"],
    ]

    start = time.monotonic_ns()
    tx = json.loads(remote(sender, command))
    elapsed_ns = time.monotonic_ns() - start
    after = capture()

    sent, duration_ms = tx["sent"], tx["duration_ms"]
    if (
        type(sent) is not int
        or sent != config["keys"] * config["packets_per_key"] * config["workers"]
        or type(duration_ms) not in (int, float)
        or duration_ms <= 0
        or not isinstance(tx["workers"], list)
        or len(tx["workers"]) != config["workers"]
        or any(
            type(worker.get("sent")) is not int
            or worker["sent"] != config["keys"] * config["packets_per_key"]
            or type(worker.get("duration_ms")) not in (int, float)
            or worker["duration_ms"] <= 0
            for worker in tx["workers"]
        )
    ):
        raise ValueError("sender did not transmit every packet")

    if (
        before["program_id"] != after["program_id"]
        or before["maps"] != after["maps"]
        or before["settings"] != after["settings"]
        or before["memory"] != after["memory"]
    ):
        raise ValueError("XDP attachment or limiter configuration changed")

    prior, current = before["counters"], after["counters"]
    global_delta = difference(prior["rl_stats"], current["rl_stats"])["0"]
    queue_delta = difference(prior["rl_queue_stats"], current["rl_queue_stats"])
    table_delta = (
        difference(prior["rl_protpen_tst"], current["rl_protpen_tst"], PROTPEN_TABLE_STATS_FIELDS)[
            "0"
        ]
        if "rl_protpen_tst" in prior
        else None
    )
    client_delta = difference(
        prior["rl_client_obs"], current["rl_client_obs"], ("passed", "dropped")
    )

    if (
        sum(item["rx"] for item in queue_delta.values()) != global_delta["rx"]
        or sum(global_delta[field] for field in ("passed", "dropped", "bypassed"))
        != global_delta["rx"]
        or global_delta["rx"] - global_delta["bypassed"] > sent
    ):
        raise ValueError("XDP accounting contains unmatched traffic")

    cold = table_delta["cold_miss_attempts"] if table_delta else 0
    return {
        "version": 1,
        "kind": config["kind"],
        "configuration": config,
        "program_id": before["program_id"],
        "interface": before["interface"],
        "sent": sent,
        "sender_duration_ms": duration_ms,
        "sender_workers": tx["workers"],
        "sender_pps": sent * 1000 / duration_ms,
        "sample_elapsed_ns": elapsed_ns,
        "xdp_ingress": global_delta["rx"] - global_delta["bypassed"],
        "xdp_ingress_fraction": (global_delta["rx"] - global_delta["bypassed"]) / sent,
        "totals": global_delta,
        "queues": queue_delta,
        "protpen_table_stats": table_delta,
        "clients": client_delta,
        "settings": before["settings"],
        "memory": before["memory"],
        "cold_guard_drop_fraction": (table_delta["guard_busy_drop"] / cold if cold else None),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("configuration", type=Path)
    parser.add_argument("--limiter-config", type=Path, required=True)
    parser.add_argument("--condition", required=True)
    parser.add_argument("--victim", default="cl-victim")
    parser.add_argument("--sender", default="cl-sender")
    parser.add_argument("--remote-repository", default="/local/repository")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    try:
        report = run(
            load_config(args.configuration),
            load_limiter_config(args.limiter_config, args.condition),
            args.victim,
            args.sender,
            args.remote_repository,
        )

        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        yaml.YAMLError,
        subprocess.CalledProcessError,
        subprocess.TimeoutExpired,
    ) as error:
        parser.exit(1, f"live workload failed: {error}\n")


if __name__ == "__main__":
    main()
