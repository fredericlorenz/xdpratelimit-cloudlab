#!/usr/bin/env python3
"""Passively measure an attached XDP limiter during a lab workload."""

import argparse
import json
import socket
import struct
import subprocess
import sys
import time
from ipaddress import IPv4Address
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "victim/ratelimit"))
from stats import FIELDS, counters, decode, map_entries, number  # noqa: E402
from verify_attack import CONFIG_FIELDS  # noqa: E402
from verify_attack_protected_state import (  # noqa: E402
    PROTPEN_TABLE_CONFIG_FIELDS,
    PROTPEN_TABLE_STATS_FIELDS,
    SKETCH_CONFIG_FIELDS,
)
from verify_attack_sender_validation import AUTH_CONFIG_FIELDS  # noqa: E402
from protpen_table_equal_memory import capture as capture_memory  # noqa: E402


def command(*arguments):
    result = subprocess.run(arguments, check=True, capture_output=True, text=True)
    return json.loads(result.stdout)


def one(value):
    if isinstance(value, list):
        if len(value) != 1:
            raise ValueError("expected one object")
        return value[0]
    return value


def load_config(path):
    document = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(document, dict) or set(document) != {
        "version",
        "kind",
        "victim_experiment_ip",
        "duration_seconds",
        "minimum_rx_packets",
    }:
        raise ValueError("invalid live-NIC configuration fields")
    if document["version"] != 1 or document["kind"] != "protpen-table-live-nic":
        raise ValueError("unsupported live-NIC configuration")

    try:
        IPv4Address(document["victim_experiment_ip"])
    except (ValueError, TypeError) as error:
        raise ValueError("victim_experiment_ip must be IPv4") from error

    duration = document["duration_seconds"]
    if type(duration) not in (int, float) or not 1 <= duration <= 3600:
        raise ValueError("duration_seconds must be 1..3600")
    minimum = document["minimum_rx_packets"]
    if type(minimum) is not int or minimum < 1:
        raise ValueError("minimum_rx_packets must be positive")
    return document


def interface_for_ip(address):
    interfaces = command("ip", "-j", "-4", "addr", "show")
    matches = [
        item["ifname"]
        for item in interfaces
        if any(info.get("local") == address for info in item.get("addr_info", []))
    ]
    if len(matches) != 1:
        raise ValueError("expected one interface with the experiment IP")
    return matches[0]


def attached_maps(interface):
    network = one(command("bpftool", "-j", "net", "show", "dev", interface))
    programs = network.get("xdp", [])
    if isinstance(programs, dict):
        programs = [programs]
    if len(programs) != 1:
        raise ValueError("expected one attached XDP program")
    program_id = programs[0]["id"]
    program = one(command("bpftool", "-j", "prog", "show", "id", str(program_id)))

    maps = {}
    for map_id in program.get("map_ids", []):
        info = one(command("bpftool", "-j", "map", "show", "id", str(map_id)))
        if info.get("name") in (
            "rl_stats",
            "rl_queue_stats",
            "rl_protpen_tst",
            "rl_config",
            "rl_auth_cfg",
            "rl_protpen_tcfg",
            "rl_client_obs",
        ):
            if info["name"] in maps:
                raise ValueError("duplicate limiter counter map")
            maps[info["name"]] = map_id

    if (
        not {
            "rl_stats",
            "rl_queue_stats",
            "rl_config",
            "rl_auth_cfg",
            "rl_protpen_tcfg",
            "rl_client_obs",
        }
        <= maps.keys()
    ):
        raise ValueError("attached program is not the expected limiter")
    return program_id, maps


def snapshot(maps):
    snapshots = {}
    for name in ("rl_stats", "rl_queue_stats"):
        entries = map_entries(command("bpftool", "-j", "map", "dump", "id", str(maps[name])))
        per_key = {}
        for entry in entries:
            totals = dict.fromkeys(FIELDS, 0)
            for value in entry["values"]:
                for field, count in counters(value["value"]).items():
                    totals[field] += count
            per_key[number(entry["key"])] = totals
        snapshots[name] = per_key

    if "rl_protpen_tst" in maps:
        entries = map_entries(
            command("bpftool", "-j", "map", "dump", "id", str(maps["rl_protpen_tst"]))
        )
        if len(entries) != 1 or number(entries[0]["key"]) != 0:
            raise ValueError("unexpected protected table counter keys")
        totals = dict.fromkeys(PROTPEN_TABLE_STATS_FIELDS, 0)
        for value in entries[0]["values"]:
            for field, count in decode(value["value"], PROTPEN_TABLE_STATS_FIELDS, "=9Q").items():
                totals[field] += count
        snapshots["rl_protpen_tst"] = {0: totals}

    entries = map_entries(command("bpftool", "-j", "map", "dump", "id", str(maps["rl_client_obs"])))
    if len(entries) != 1 or number(entries[0]["key"]) != 0:
        raise ValueError("unexpected client observation keys")
    raw = bytes(int(byte, 16) if isinstance(byte, str) else byte for byte in entries[0]["value"])
    if len(raw) != 4 * struct.calcsize("=IIQQ"):
        raise ValueError("invalid client observation ABI")

    clients = {}
    for source, _, passed, dropped in struct.iter_unpack("=IIQQ", raw):
        if source:
            address = socket.inet_ntoa(source.to_bytes(4, sys.byteorder))
            if address in clients:
                raise ValueError("duplicate observed client")
            clients[address] = {"passed": passed, "dropped": dropped}
    snapshots["rl_client_obs"] = clients
    return snapshots


def limiter_settings(maps, counters, memory):
    def value(name, fields, fmt):
        entries = map_entries(command("bpftool", "-j", "map", "dump", "id", str(maps[name])))
        if len(entries) != 1 or number(entries[0]["key"]) != 0:
            raise ValueError(f"unexpected {name} keys")
        raw = entries[0]["value"]
        if name == "rl_config":
            if isinstance(raw, dict):
                result = decode(raw, fields, fmt)
                result.update({field: number(raw.get(field, 0)) for field in SKETCH_CONFIG_FIELDS})
                return result
            return decode(raw, fields + SKETCH_CONFIG_FIELDS, "=QQIIIIIIQIIQ")
        return decode(raw, fields, fmt)

    state = [item for item in memory["maps"] if item["name"] == "rl_state"]
    if len(state) != 1:
        raise ValueError("state map is missing")
    return {
        "limiter": value("rl_config", CONFIG_FIELDS, "=QQIIIIIIQ"),
        "validation": value("rl_auth_cfg", AUTH_CONFIG_FIELDS, "=QQIHH"),
        "table": value("rl_protpen_tcfg", PROTPEN_TABLE_CONFIG_FIELDS, "=IIQQ"),
        "state_max_entries": state[0]["max_entries"],
        "client_sources": list(counters["rl_client_obs"]),
        "program_variant": (
            "sketch" if any(item["name"] == "rl_sketch_tat" for item in memory["maps"]) else "table"
        ),
    }


def load_limiter_config(path, condition):
    document = yaml.safe_load(path.read_text(encoding="utf-8"))
    if (
        not isinstance(document, dict)
        or set(document)
        != {"version", "kind", "rate_pps", "burst", "entries_per_lru", "conditions"}
        or document["version"] != 1
        or document["kind"] != "protpen-table-limiter"
        or not isinstance(document["conditions"], dict)
        or condition not in document["conditions"]
    ):
        raise ValueError("invalid expected limiter condition")

    selected = document["conditions"][condition]
    required = {"validate_senders", "buckets", "ways", "client_sources"}
    optional = {"sketch_rows", "sketch_columns", "sketch_seed", "program_variant"}
    if (
        not isinstance(selected, dict)
        or not required <= set(selected)
        or set(selected) - required - optional
    ):
        raise ValueError("invalid expected limiter settings")

    config = {
        **{key: document[key] for key in ("rate_pps", "burst", "entries_per_lru")},
        **selected,
    }
    config.setdefault("sketch_rows", 0)
    config.setdefault("sketch_columns", 4096)
    config.setdefault("sketch_seed", None)
    config.setdefault("program_variant", "sketch" if config["sketch_rows"] else "table")

    if (
        any(
            type(config[key]) is not int or config[key] < 1
            for key in ("rate_pps", "burst", "entries_per_lru", "ways")
        )
        or type(config["buckets"]) is not int
        or config["buckets"] < 0
        or (config["buckets"] and config["buckets"] & (config["buckets"] - 1))
        or type(config["validate_senders"]) is not bool
        or not isinstance(config["client_sources"], list)
        or len(config["client_sources"]) > 4
        or any(not isinstance(source, str) for source in config["client_sources"])
        or len(set(config["client_sources"])) != len(config["client_sources"])
        or type(config["sketch_rows"]) is not int
        or not 0 <= config["sketch_rows"] <= 4
        or type(config["sketch_columns"]) is not int
        or not 16 <= config["sketch_columns"] <= 65536
        or config["sketch_columns"] & (config["sketch_columns"] - 1)
        or (
            config["sketch_seed"] is not None
            and (
                type(config["sketch_seed"]) is not int
                or not 0 <= config["sketch_seed"] <= 0xFFFFFFFFFFFFFFFF
                or not config["sketch_rows"]
            )
        )
        or config["program_variant"] not in ("table", "sketch")
        or (config["sketch_rows"] and config["program_variant"] != "sketch")
        or (config["buckets"] and config["program_variant"] != "table")
    ):
        raise ValueError("invalid expected limiter values")

    for source in config["client_sources"]:
        IPv4Address(source)
    return config


def verify_limiter(report, expected):
    expected = {
        "sketch_rows": 0,
        "sketch_columns": 4096,
        "sketch_seed": None,
        "program_variant": "table",
        **expected,
    }
    actual = report["settings"]
    limiter, table = actual["limiter"], actual["table"]
    maps = {item["name"]: item for item in report["memory"]["maps"]}

    checks = (
        limiter["rate_pps"] == expected["rate_pps"]
        and limiter["burst"] == expected["burst"]
        and limiter["interval_ns"] == 1000000000 // expected["rate_pps"]
        and limiter["tolerance_ns"] == (expected["burst"] - 1) * limiter["interval_ns"]
        and limiter["key_mode"] == 0
        and limiter["map_mode"] == 1
        and actual["validation"]["enabled"] == expected["validate_senders"]
        and table["buckets"] == expected["buckets"]
        and (not table["buckets"] or table["ways"] == expected["ways"])
        and maps["rl_state"]["type"] == "lru_hash"
        and maps["rl_state"]["flags"] & 2
        and (
            maps.get("rl_protpen_tbl", {}).get("max_entries") == max(1, table["buckets"])
            if expected["program_variant"] == "table"
            else "rl_protpen_tbl" not in maps
        )
        and limiter.get("sketch_rows", 0) == expected["sketch_rows"]
        and (
            not expected["sketch_rows"]
            or (
                limiter["sketch_columns"] == expected["sketch_columns"]
                and maps.get("rl_sketch_tat", {}).get("max_entries")
                == expected["sketch_rows"] * expected["sketch_columns"]
                and maps.get("rl_sketch_guard", {}).get("max_entries") == expected["sketch_columns"]
            )
        )
        and (expected["sketch_seed"] is None or limiter["sketch_seed"] == expected["sketch_seed"])
        and actual.get("program_variant", "table") == expected["program_variant"]
        and actual["state_max_entries"]
        == expected["entries_per_lru"] * report["memory"]["possible_cpus"]
        and actual["client_sources"] == expected["client_sources"]
    )

    if not checks:
        raise ValueError("attached limiter differs from expected configuration")


def difference(before, after, fields=FIELDS):
    if before.keys() != after.keys():
        raise ValueError("counter keys changed during sample")
    result = {}
    for key in before:
        result[key] = {}
        for field in fields:
            delta = after[key][field] - before[key][field]
            if delta < 0:
                raise ValueError("counter reset during sample")
            result[key][field] = delta
    return result


def run(document, expected=None, ready_file=None):
    before = capture_once(document)
    if expected:
        verify_limiter(before, expected)

    start = time.monotonic_ns()
    if ready_file:
        ready_file.write_text(str(before["program_id"]), encoding="utf-8")
    try:
        time.sleep(document["duration_seconds"])
        elapsed_ns = time.monotonic_ns() - start
        after = capture_once(document)
    finally:
        if ready_file:
            ready_file.unlink(missing_ok=True)
    if (
        after["program_id"] != before["program_id"]
        or after["maps"] != before["maps"]
        or after["settings"] != before["settings"]
        or after["memory"] != before["memory"]
    ):
        raise ValueError("XDP attachment changed during sample")

    prior, current = before["counters"], after["counters"]
    global_delta = difference(prior["rl_stats"], current["rl_stats"])
    queue_delta = difference(prior["rl_queue_stats"], current["rl_queue_stats"])
    table_delta = (
        difference(prior["rl_protpen_tst"], current["rl_protpen_tst"], PROTPEN_TABLE_STATS_FIELDS)[
            0
        ]
        if "rl_protpen_tst" in prior
        else None
    )
    client_delta = difference(
        prior["rl_client_obs"], current["rl_client_obs"], ("passed", "dropped")
    )

    if len(global_delta) != 1 or 0 not in global_delta:
        raise ValueError("expected one global counter key")
    totals = global_delta[0]
    if (
        totals["rx"] < document["minimum_rx_packets"]
        or sum(values["rx"] for values in queue_delta.values()) != totals["rx"]
        or totals["passed"] + totals["dropped"] + totals["bypassed"] != totals["rx"]
    ):
        raise ValueError("incomplete or inconsistent XDP packet accounting")

    return {
        "version": 1,
        "kind": document["kind"],
        "interface": before["interface"],
        "program_id": before["program_id"],
        "elapsed_ns": elapsed_ns,
        "sample_window_rx_packets_per_second": totals["rx"] * 1e9 / elapsed_ns,
        "totals": totals,
        "queues": queue_delta,
        "protpen_table_stats": table_delta,
        "clients": client_delta,
        "settings": before["settings"],
        "memory": before["memory"],
    }


def capture_once(document):
    interface = interface_for_ip(document["victim_experiment_ip"])
    program_id, maps = attached_maps(interface)
    counters = snapshot(maps)
    memory = capture_memory(program_id)
    return {
        "program_id": program_id,
        "interface": interface,
        "maps": maps,
        "counters": counters,
        "settings": limiter_settings(maps, counters, memory),
        "memory": memory,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("configuration", type=Path)
    parser.add_argument("--snapshot", action="store_true")
    parser.add_argument("--limiter-config", type=Path)
    parser.add_argument("--condition")
    parser.add_argument("--ready-file", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    try:
        document = load_config(args.configuration)
        if bool(args.limiter_config) != bool(args.condition):
            raise ValueError("--limiter-config and --condition must be used together")
        expected = (
            load_limiter_config(args.limiter_config, args.condition)
            if args.limiter_config
            else None
        )

        report = (
            capture_once(document) if args.snapshot else run(document, expected, args.ready_file)
        )
        if expected:
            verify_limiter(report, expected)

        output = json.dumps(report, indent=2) + "\n"
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(output, encoding="utf-8")
        else:
            sys.stdout.write(output)
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        yaml.YAMLError,
        subprocess.CalledProcessError,
    ) as error:
        parser.exit(1, f"live-NIC measurement failed: {error}\n")


if __name__ == "__main__":
    main()
