#!/usr/bin/env python3
"""Check a matched table/sketch hot-source live-workload pair."""

import argparse
import json
from pathlib import Path


def require(condition, message):
    if not condition:
        raise ValueError(message)


def check_settings(table, sketch):
    a, b = table["settings"], sketch["settings"]
    common = ("rate_pps", "burst", "interval_ns", "tolerance_ns", "key_mode", "map_mode")
    require(
        a["program_variant"] == "table"
        and a["table"]["buckets"] > 0
        and a["table"]["ways"] == 4
        and a["limiter"]["sketch_rows"] == 0
        and b["program_variant"] == "sketch"
        and b["table"]["buckets"] == 0
        and b["limiter"]["sketch_rows"] == 3
        and b["limiter"]["sketch_columns"] == 4 * a["table"]["buckets"],
        "limiter settings or host differ between reports",
    )
    require(
        all(a["limiter"][field] == b["limiter"][field] for field in common)
        and a["validation"] == b["validation"]
        and a["state_max_entries"] == b["state_max_entries"]
        and a["client_sources"] == b["client_sources"]
        and table["interface"] == sketch["interface"]
        and table["memory"]["possible_cpus"] == sketch["memory"]["possible_cpus"],
        "limiter settings or host differ between reports",
    )
    memory = [report["memory"]["total_bytes_memlock"] for report in (table, sketch)]
    require(
        min(memory) > 0 and max(memory) <= 1.05 * min(memory), "map memory differs by more than 5%"
    )
    return memory


def check_traffic(report):
    totals = report["totals"]
    require(
        report["xdp_ingress"] >= 0.99 * report["sent"]
        and report["xdp_ingress"] == totals["rx"] - totals["bypassed"]
        and totals["passed"] + totals["dropped"] == report["xdp_ingress"]
        and report["sender_pps"] > 0,
        "incomplete sender-to-XDP packet accounting",
    )
    return {queue: counts["rx"] for queue, counts in report["queues"].items() if counts["rx"]}


def compare(table, sketch):
    workload = table["configuration"]
    require(
        table.get("kind") == "protpen-table-live-workload"
        and sketch.get("kind") == table["kind"]
        and workload == sketch["configuration"]
        and workload["profile"] == "probe"
        and workload["keys"] == 1,
        "reports must use the same hot-source workload",
    )

    memory = check_settings(table, sketch)
    require(
        table["sent"]
        == sketch["sent"]
        == workload["keys"] * workload["packets_per_key"] * workload["workers"],
        "offered packet counts differ",
    )

    stats = table["protpen_table_stats"]
    require(
        stats
        and stats["promotions"] > 0
        and stats["protected_pass"] + stats["protected_drop"] > 0
        and sketch["totals"].get("sketch_misses", 0) > 0
        and sketch["totals"]["passed"] > 0,
        "both penalty paths must be active",
    )

    table_queues, sketch_queues = check_traffic(table), check_traffic(sketch)
    require(
        table_queues.keys() == sketch_queues.keys()
        and all(
            abs(table_queues[queue] - sketch_queues[queue]) <= 0.05 * table["sent"]
            for queue in table_queues
        ),
        "RX queue distribution differs between reports",
    )

    rates = [report["sender_pps"] for report in (table, sketch)]
    require(max(rates) <= 1.1 * min(rates), "offered packet rates differ by more than 10%")

    return {
        "kind": "paired-protpen-hot-live",
        "workload": workload,
        "rx_queues": sorted(table_queues),
        "sent_per_run": table["sent"],
        "table": {
            "sender_pps": rates[0],
            "xdp_ingress": table["xdp_ingress"],
            "map_bytes": memory[0],
            "passed": table["totals"]["passed"],
            "dropped": table["totals"]["dropped"],
        },
        "sketch": {
            "sender_pps": rates[1],
            "xdp_ingress": sketch["xdp_ingress"],
            "map_bytes": memory[1],
            "passed": sketch["totals"]["passed"],
            "dropped": sketch["totals"]["dropped"],
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("table", type=Path)
    parser.add_argument("sketch", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        report = compare(
            json.loads(args.table.read_text(encoding="utf-8")),
            json.loads(args.sketch.read_text(encoding="utf-8")),
        )
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(1, f"hot-source pair invalid: {error}\n")


if __name__ == "__main__":
    main()
