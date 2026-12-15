#!/usr/bin/env python3
"""Capture and compare memory charged to BPF maps of selected programs."""

import argparse
import json
import subprocess
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def one(value):
    if isinstance(value, list):
        if len(value) != 1:
            raise ValueError("expected exactly one BPF object")
        return value[0]
    return value


def bpftool(*arguments):
    result = subprocess.run(
        ["bpftool", "-j", *map(str, arguments)], check=True, capture_output=True, text=True
    )
    return one(json.loads(result.stdout))


def possible_cpu_count(path=Path("/sys/devices/system/cpu/possible")):
    cpus = set()
    for part in path.read_text(encoding="utf-8").strip().split(","):
        endpoints = part.split("-")
        if len(endpoints) not in (1, 2):
            raise ValueError("invalid possible CPU list")
        first = int(endpoints[0])
        last = int(endpoints[-1])
        if first < 0 or last < first:
            raise ValueError("invalid possible CPU range")
        cpus.update(range(first, last + 1))
    if not cpus:
        raise ValueError("empty possible CPU list")
    return len(cpus)


def capture(program_id):
    program = bpftool("prog", "show", "id", program_id)
    if program.get("id") != program_id or not program.get("map_ids"):
        raise ValueError("program ID or map list is missing")

    maps = []
    for map_id in program["map_ids"]:
        info = bpftool("map", "show", "id", map_id)
        if info.get("id") != map_id or not isinstance(info.get("bytes_memlock"), int):
            raise ValueError(f"map {map_id} lacks a measured memory charge")

        maps.append(
            {
                key: info[key]
                for key in (
                    "id",
                    "name",
                    "type",
                    "flags",
                    "max_entries",
                    "bytes_key",
                    "bytes_value",
                    "bytes_memlock",
                )
            }
        )

    if len({item["id"] for item in maps}) != len(maps):
        raise ValueError("duplicate map IDs in program")
    return {
        "version": 1,
        "kind": "bpf-map-memory",
        "program_id": program_id,
        "possible_cpus": possible_cpu_count(),
        "total_bytes_memlock": sum(item["bytes_memlock"] for item in maps),
        "maps": maps,
    }


def load_config(path):
    document = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(document, dict) or set(document) != {
        "version",
        "kind",
        "maximum_deviation_percent",
        "conditions",
    }:
        raise ValueError("expected version, kind, maximum_deviation_percent, conditions")
    if document["version"] != 1 or document["kind"] != "protpen-table-equal-memory":
        raise ValueError("unsupported comparison configuration")

    deviation = document["maximum_deviation_percent"]
    if type(deviation) not in (int, float) or not 0 <= deviation <= 100:
        raise ValueError("maximum_deviation_percent must be 0..100")
    conditions = document["conditions"]
    if not isinstance(conditions, list) or len(conditions) < 2:
        raise ValueError("at least two conditions are required")

    names = set()
    for condition in conditions:
        if not isinstance(condition, dict) or set(condition) != {"name", "report", "active_cpus"}:
            raise ValueError("each condition needs name, report, active_cpus")

        name, report = condition["name"], condition["report"]
        if (
            not isinstance(name, str)
            or not name
            or name in names
            or not isinstance(report, str)
            or not report
        ):
            raise ValueError("condition names and report paths must be valid")
        names.add(name)
        if type(condition["active_cpus"]) is not int or condition["active_cpus"] < 1:
            raise ValueError("active_cpus must be a positive integer")
    return document


def compare(document, config_dir):
    conditions = []
    for item in document["conditions"]:
        path = (config_dir / item["report"]).resolve()
        report = json.loads(path.read_text(encoding="utf-8"))
        maps = report.get("maps")
        if report.get("kind") != "bpf-map-memory" or not isinstance(maps, list):
            raise ValueError(f"invalid memory report for {item['name']}")

        possible_cpus = report.get("possible_cpus")
        if (
            type(possible_cpus) is not int
            or possible_cpus < 1
            or item["active_cpus"] > possible_cpus
        ):
            raise ValueError(f"invalid CPU counts for {item['name']}")

        if (
            not maps
            or len({entry["id"] for entry in maps}) != len(maps)
            or any(
                type(entry.get("bytes_memlock")) is not int or entry["bytes_memlock"] < 0
                for entry in maps
            )
        ):
            raise ValueError(f"invalid map charges for {item['name']}")

        total = sum(entry["bytes_memlock"] for entry in maps)
        if total <= 0 or report.get("total_bytes_memlock") != total:
            raise ValueError(f"memory total mismatch for {item['name']}")

        state = [entry for entry in maps if entry.get("name") == "rl_state"]
        if len(state) != 1:
            raise ValueError(f"expected one rl_state map for {item['name']}")
        capacity = state[0]["max_entries"]
        flags = state[0].get("flags")
        if type(capacity) is not int or capacity < 1 or type(flags) is not int:
            raise ValueError(f"invalid state capacity for {item['name']}")

        local_lru = bool(flags & 2)  # BPF_F_NO_COMMON_LRU
        if local_lru and capacity % possible_cpus:
            raise ValueError(f"local LRU size is not CPU-aligned for {item['name']}")
        effective = capacity // possible_cpus * item["active_cpus"] if local_lru else capacity

        conditions.append(
            {
                "name": item["name"],
                "program_id": report["program_id"],
                "bytes_memlock": total,
                "state_max_entries": capacity,
                "effective_active_capacity": effective,
                "possible_cpus": possible_cpus,
                "active_cpus": item["active_cpus"],
            }
        )

    totals = [item["bytes_memlock"] for item in conditions]
    deviation = 100 * (max(totals) - min(totals)) / min(totals)
    return {
        "version": 1,
        "kind": document["kind"],
        "conditions": conditions,
        "deviation_percent": deviation,
        "within_budget": deviation <= document["maximum_deviation_percent"],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subcommands = parser.add_subparsers(dest="action", required=True)
    capture_parser = subcommands.add_parser("capture")
    capture_parser.add_argument("program_id", type=int)
    capture_parser.add_argument("--output", type=Path, required=True)
    compare_parser = subcommands.add_parser("compare")
    compare_parser.add_argument("configuration", type=Path)
    compare_parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    try:
        if args.action == "capture":
            if args.program_id < 1:
                raise ValueError("program ID must be positive")
            report = capture(args.program_id)
        else:
            document = load_config(args.configuration)
            report = compare(document, ROOT)

        output = json.dumps(report, indent=2) + "\n"
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(output, encoding="utf-8")
        else:
            sys.stdout.write(output)

        if args.action == "compare" and not report["within_budget"]:
            return 1
        return 0
    except (OSError, ValueError, KeyError, yaml.YAMLError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"memory comparison failed: {error}\n")


if __name__ == "__main__":
    sys.exit(main())
