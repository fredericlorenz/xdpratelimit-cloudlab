#!/usr/bin/env python3
"""Capture program-scoped evidence and verify a fresh, isolated source-key trial."""

import argparse
from collections import Counter
import json
import re
import socket
import struct
import subprocess
import sys
from pathlib import Path

from stats import counters, number

CONFIG_FIELDS = (
    "interval_ns",
    "tolerance_ns",
    "rate_pps",
    "burst",
    "key_mode",
    "map_mode",
    "target_saddr",
    "target_enabled",
    "trial_id",
)
SKETCH_CONFIG_FIELDS = ("sketch_rows", "sketch_columns", "sketch_seed")
FIELDS = (
    "first_created_ns",
    "latest_created_ns",
    "initializations",
    "map_insertions",
    "passed",
    "dropped",
    "first_cpu",
    "latest_cpu",
    "first_queue",
    "latest_queue",
    "event_count",
    "event_overflow",
)
EVENT_FIELDS = ("observed_ns", "prior_tat_ns", "created_ns", "cpu", "queue", "action", "inserted")
AUTH_CONFIG_FIELDS = ("interval_ns", "tolerance_ns", "daddr", "port", "enabled")
AUTH_STATS_FIELDS = ("control_passed", "control_dropped", "new_key_rejected", "permission_consumed")
PROTPEN_TABLE_CONFIG_FIELDS = ("buckets", "ways", "seed", "seed_high")
PROTPEN_TABLE_STATS_FIELDS = (
    "protected_pass",
    "protected_drop",
    "promotions",
    "promotion_full",
    "promotion_busy",
    "guard_busy_drop",
    "cold_miss_attempts",
    "reused_recovered",
    "errors",
)
MAP_MODES = (
    "shared-global",
    "shared-local",
    "percpu-global",
    "percpu-local",
    "hash-shared",
    "hash-percpu",
)
RESULTS_DIR = Path(__file__).resolve().parents[2] / "results"


def result_name(value):
    if len(value) > 160 or "__" in value or not re.fullmatch(r"[A-Za-z0-9_-]+", value):
        raise argparse.ArgumentTypeError(
            "result name must contain only letters, digits, hyphens and single underscores"
        )
    return value


def decode(value, fields, fmt):
    if isinstance(value, dict):
        return {field: number(value[field]) for field in fields}
    raw = bytes(int(byte, 16) if isinstance(byte, str) else byte for byte in value)
    if len(raw) != struct.calcsize(fmt):
        raise ValueError(f"incompatible audit ABI: {len(raw)} bytes for {fmt}")
    return dict(zip(fields, struct.unpack(fmt, raw)))


def decode_target_stats(value):
    return decode(value, FIELDS, "=QQQQQQIIIIQQ")


def bpf(*args):
    result = subprocess.run(
        ["bpftool", "-j", *map(str, args)], check=True, capture_output=True, text=True
    )
    return json.loads(result.stdout)


def one(value):
    if isinstance(value, list):
        if len(value) != 1:
            raise ValueError("expected exactly one BPF object")
        return value[0]
    return value


def capture(program_id):
    # Resolve IDs through the selected program; never select by ambiguous map names.
    program = one(bpf("prog", "show", "id", program_id))
    maps = {}
    charges = []
    for map_id in program["map_ids"]:
        info = one(bpf("map", "show", "id", map_id))
        charges.append(info.get("bytes_memlock"))
        name = info["name"]
        if name in (
            "rl_config",
            "rl_target_stats",
            "rl_events",
            "rl_state",
            "rl_stats",
            "rl_sketch_tat",
            "rl_sketch_guard",
            "rl_queue_stats",
            "rl_auth",
            "rl_auth_cfg",
            "rl_auth_stats",
            "rl_protpen_tbl",
            "rl_protpen_tcfg",
            "rl_protpen_tst",
        ):
            if name in maps:
                raise ValueError(f"duplicate map {name}")
            maps[name] = {"info": info}
    for name in ("rl_config", "rl_target_stats", "rl_events", "rl_stats", "rl_queue_stats"):
        maps[name]["entries"] = bpf("map", "dump", "id", maps[name]["info"]["id"])
    for name in ("rl_auth_cfg", "rl_auth_stats", "rl_protpen_tcfg", "rl_protpen_tst"):
        if name in maps:
            maps[name]["entries"] = bpf("map", "dump", "id", maps[name]["info"]["id"])
    # All trial traffic must have stopped before capture.
    for name in ("rl_config", "rl_target_stats", "rl_stats", "rl_queue_stats"):
        if bpf("map", "dump", "id", maps[name]["info"]["id"]) != maps[name]["entries"]:
            raise ValueError("configuration or traffic counters changed during capture")
    for name in ("rl_auth_cfg", "rl_auth_stats", "rl_protpen_tcfg", "rl_protpen_tst"):
        if (
            name in maps
            and bpf("map", "dump", "id", maps[name]["info"]["id"]) != maps[name]["entries"]
        ):
            raise ValueError("sender-validation configuration or counters changed during capture")
    return {
        "schema_version": 2,
        "program": program,
        "maps": maps,
        "total_bytes_memlock": (
            sum(charges) if charges and all(type(n) is int and n >= 0 for n in charges) else None
        ),
    }


def unpack_aggregate_evidence(evidence):
    if evidence["schema_version"] != 2:
        raise ValueError("unsupported evidence schema")
    maps = evidence["maps"]

    def single(name):
        entry = one(maps[name]["entries"])
        if number(entry["key"]) != 0:
            raise ValueError(f"unexpected {name} key")
        return entry["value"]

    value = single("rl_config")
    if isinstance(value, dict):
        config = decode(value, CONFIG_FIELDS, "=QQIIIIIIQ")
        config.update({field: number(value.get(field, 0)) for field in SKETCH_CONFIG_FIELDS})
    else:
        raw = bytes(int(byte, 16) if isinstance(byte, str) else byte for byte in value)
        if len(raw) == struct.calcsize("=QQIIIIIIQ"):
            config = decode(value, CONFIG_FIELDS, "=QQIIIIIIQ")
            config.update(dict.fromkeys(SKETCH_CONFIG_FIELDS, 0))
        else:
            config = decode(value, CONFIG_FIELDS + SKETCH_CONFIG_FIELDS, "=QQIIIIIIQIIQ")
    stats = decode_target_stats(single("rl_target_stats"))
    return config, stats


def unpack_evidence(evidence):
    config, stats = unpack_aggregate_evidence(evidence)
    maps = evidence["maps"]
    event_slots = {
        number(e["key"]): decode(e["value"], EVENT_FIELDS, "=QQQIIII")
        for e in maps["rl_events"]["entries"]
    }
    if stats["event_overflow"] or stats["event_count"] > 256:
        raise ValueError("target audit overflowed")
    events = [event_slots[i] for i in range(stats["event_count"])]
    return config, stats, events


def packet_counts(entries):
    counts = {}
    for entry in entries:
        slot = number(entry["key"])
        for value in entry["values"]:
            fields = counters(value["value"])
            counts[slot, number(value["cpu"])] = fields["passed"] + fields["dropped"]
    return counts


def admission_evidence(maps):
    config = maps.get("rl_auth_cfg")
    if config is None:
        return None
    entry = one(config["entries"])
    if number(entry["key"]) != 0:
        raise ValueError("unexpected rl_auth_cfg key")
    value = entry["value"]
    enabled = (
        number(value["enabled"])
        if isinstance(value, dict)
        else decode(value, AUTH_CONFIG_FIELDS, "=QQIHH")["enabled"]
    )
    if enabled not in (0, 1):
        raise ValueError("invalid sender-validation setting")
    if enabled == 0:
        return None

    entry = one(maps["rl_auth_stats"]["entries"])
    if number(entry["key"]) != 0:
        raise ValueError("unexpected rl_auth_stats key")
    totals = dict.fromkeys(AUTH_STATS_FIELDS, 0)
    for cpu in entry["values"]:
        for field, value in decode(cpu["value"], AUTH_STATS_FIELDS, "=QQQQ").items():
            totals[field] += value
    return totals


def protpen_table_evidence(maps):
    config_map = maps.get("rl_protpen_tcfg")
    if config_map is None:
        return None
    entry = one(config_map["entries"])
    if number(entry["key"]) != 0:
        raise ValueError("unexpected rl_protpen_tcfg key")
    config = decode(entry["value"], PROTPEN_TABLE_CONFIG_FIELDS, "=IIQQ")
    if config["buckets"] == 0:
        return None
    buckets, ways = config["buckets"], config["ways"]
    if buckets > 65536 or buckets & (buckets - 1) or not 1 <= ways <= 8:
        raise ValueError("invalid protected penalty table dimensions")
    table_info = maps["rl_protpen_tbl"]["info"]
    if number(table_info["max_entries"]) != buckets:
        raise ValueError("protected penalty table size differs from configuration")
    entry = one(maps["rl_protpen_tst"]["entries"])
    if number(entry["key"]) != 0:
        raise ValueError("unexpected rl_protpen_tst key")
    totals = dict.fromkeys(PROTPEN_TABLE_STATS_FIELDS, 0)
    for cpu in entry["values"]:
        for field, value in decode(cpu["value"], PROTPEN_TABLE_STATS_FIELDS, "=9Q").items():
            totals[field] += value
    return {
        "config": config,
        "stats": totals,
        "raw_table_bytes": buckets * number(table_info["bytes_value"]),
    }


def evaluate(summary, evidence, expect="either"):
    """Separate invalid trials from limiter outcomes and RSS steering outcomes."""
    config, stats, events = unpack_evidence(evidence)
    failures = []

    def require(condition, message):
        if not condition:
            failures.append(message)

    require(summary["schema_version"] == 2, "unsupported sender schema")
    require(
        summary.get("chaff_profile") in ("random", "steered"), "missing or invalid chaff profile"
    )
    require(
        config["trial_id"] > 0 and summary["trial_id"] == config["trial_id"],
        "trial identity mismatch",
    )
    require(
        config["target_enabled"] == 1 and config["key_mode"] == 0,
        "verification requires an audited source-address key",
    )
    source = int.from_bytes(socket.inet_aton(summary["target_source"]), sys.byteorder)
    require(config["target_saddr"] == source, "audited source differs from sender target")
    require(0 <= config["map_mode"] < len(MAP_MODES), "invalid map mode")
    require(
        config["rate_pps"] > 0 and config["interval_ns"] > 0 and config["burst"] > 0,
        "invalid limiter configuration",
    )
    if config["rate_pps"] > 0:
        require(
            config["interval_ns"] == 1000000000 // config["rate_pps"],
            "interval differs from configured rate",
        )
    require(
        config["tolerance_ns"] == (config["burst"] - 1) * config["interval_ns"],
        "invalid GCRA tolerance",
    )
    sketch_enabled = config["sketch_rows"] > 0
    if sketch_enabled:
        require(
            config["map_mode"] == 1
            and 1 <= config["sketch_rows"] <= 4
            and 16 <= config["sketch_columns"] <= 65536
            and not config["sketch_columns"] & (config["sketch_columns"] - 1),
            "invalid penalty-sketch configuration",
        )
        for name, size in (
            ("rl_sketch_tat", config["sketch_rows"] * config["sketch_columns"]),
            ("rl_sketch_guard", config["sketch_columns"]),
        ):
            require(
                name in evidence["maps"]
                and evidence["maps"].get(name, {}).get("info", {}).get("max_entries") == size,
                f"{name} size differs from penalty-sketch configuration",
            )
    for phase in ("warmup", "chaff", "retry"):
        require(
            summary[f"{phase}_sent"] == summary[f"{phase}_intended"],
            f"{phase} transmission was incomplete",
        )
    require(summary["within_deadline"] is True, "sender exceeded its diagnostic deadline")
    times = [summary[k] for k in ("start_ns", "warmup_end_ns", "chaff_end_ns", "retry_end_ns")]
    require(times[0] > 0 and times == sorted(times), "invalid sender phase timestamps")
    require(times[-1] - times[1] <= summary["deadline_ns"], "inconsistent sender deadline")
    warmup_count, retry_count = summary["warmup_sent"], summary["retry_sent"]
    require(warmup_count >= config["burst"] and retry_count > 0, "warmup must exhaust the burst")
    require(
        len(events) == warmup_count + retry_count,
        "missing or extra target packets; phase assignment is ambiguous",
    )
    expected_packets = warmup_count + summary["chaff_sent"] + retry_count
    global_counts = packet_counts(evidence["maps"]["rl_stats"]["entries"])
    queue_counts = packet_counts(evidence["maps"]["rl_queue_stats"]["entries"])
    admission = admission_evidence(evidence["maps"])
    protpen_table = protpen_table_evidence(evidence["maps"])
    require(
        not (sketch_enabled and protpen_table is not None),
        "sketch and protected table cannot both be enabled",
    )
    diagnostics = {
        "expected_target_packets": warmup_count + retry_count,
        "observed_target_packets": len(events),
        "expected_ipv4_packets": expected_packets,
        "observed_ipv4_packets": sum(global_counts.values()),
        "observed_queue_ipv4_packets": sum(queue_counts.values()),
        "state_insert_failures": sum(
            counters(cpu["value"])["insert_fail"]
            for entry in evidence["maps"]["rl_stats"]["entries"]
            for cpu in entry["values"]
        ),
        "victim_packets_by_queue_cpu": [
            {"queue": queue, "cpu": cpu, "packets": count}
            for (queue, cpu), count in sorted(queue_counts.items())
            if count
        ],
    }
    if sketch_enabled:
        sketch_fields = (
            "sketch_misses",
            "sketch_inherited",
            "sketch_rate_drop",
            "sketch_busy_drop",
            "sketch_fail_drop",
        )
        diagnostics["sketch_stats"] = {
            field: sum(
                counters(cpu["value"])[field]
                for entry in evidence["maps"]["rl_stats"]["entries"]
                for cpu in entry["values"]
            )
            for field in sketch_fields
        }
        target_sketch_drops = sum(event["action"] == 13 for event in events)
        require(
            diagnostics["sketch_stats"]["sketch_rate_drop"] >= target_sketch_drops,
            "sketch drop counters are below target events",
        )
        diagnostics["sketch_chaff_rate_drops"] = (
            diagnostics["sketch_stats"]["sketch_rate_drop"] - target_sketch_drops
        )
    require(
        sum(global_counts.values()) == expected_packets
        and sum(queue_counts.values()) == expected_packets,
        "victim packet count differs from sender; chaff loss or background traffic",
    )
    require(
        all(
            slot == 0 and count == sum(n for (q, c), n in queue_counts.items() if c == cpu)
            for (slot, cpu), count in global_counts.items()
        ),
        "victim global and queue counters disagree by CPU",
    )
    if admission is not None:
        state_inserts = sum(
            counters(cpu["value"])["map_inserts"]
            for entry in evidence["maps"]["rl_stats"]["entries"]
            for cpu in entry["values"]
        )
        diagnostics["admission_stats"] = admission
        diagnostics["state_map_insertions"] = state_inserts
        require(
            admission["new_key_rejected"] == summary["chaff_sent"],
            "validation did not reject every chaff packet",
        )
        require(
            admission["permission_consumed"] == 1,
            "validation did not consume exactly one target permit",
        )
        require(state_inserts == 1, "validation allowed unexpected limiter state insertions")
    if protpen_table is not None:
        diagnostics["protpen_table"] = protpen_table
        require(config["map_mode"] == 1, "protected penalty table requires shared-local mode")
        target_actions = Counter(event["action"] for event in events)
        table_stats = protpen_table["stats"]
        for field, action in (
            ("promotions", 6),
            ("protected_pass", 7),
            ("protected_drop", 8),
            ("promotion_full", 9),
            ("errors", 11),
            ("guard_busy_drop", 12),
        ):
            require(
                table_stats[field] >= target_actions[action],
                f"protected penalty table {field} is below audited target events",
            )
        require(
            table_stats["promotion_busy"] + table_stats["guard_busy_drop"] >= target_actions[10],
            "protected penalty table busy count is incomplete",
        )
    if failures:
        return {"valid": False, "outcome": "invalid", "failures": failures, **diagnostics}
    warmup, retry = events[:warmup_count], events[warmup_count:]
    first = warmup[0]
    require(
        first["action"] == (16 if sketch_enabled else 3) and first["inserted"] == 1,
        "target did not start with a fresh global insertion",
    )
    require(
        all(e["cpu"] == first["cpu"] and e["queue"] == first["queue"] for e in events),
        "target moved CPU or RX queue",
    )
    if expect != "missteered":
        require(first["queue"] == summary["target_queue"], "target RSS prediction was incorrect")
    target_counts = Counter((event["queue"], event["cpu"]) for event in events)
    chaff_by_queue = Counter()
    for (queue, cpu), count in queue_counts.items():
        target_count = target_counts.get((queue, cpu), 0)
        require(count >= target_count, "queue counters are below observed target packets")
        if count >= target_count:
            chaff_by_queue[queue] += count - target_count
    for key, target_count in target_counts.items():
        require(
            queue_counts.get(key, 0) >= target_count, "target event is missing from queue counters"
        )
    require(
        sum(chaff_by_queue.values()) == summary["chaff_sent"],
        "queue counters do not account for all chaff packets",
    )
    chaff_on_target_queue = chaff_by_queue[first["queue"]]
    steering_outcome = "not-applicable"
    if summary["chaff_profile"] == "steered":
        steering_outcome = (
            "steered" if chaff_on_target_queue == summary["chaff_sent"] else "missteered"
        )
        if expect != "missteered":
            require(
                chaff_on_target_queue == summary["chaff_sent"],
                "steered chaff did not all reach the target queue",
            )
            require(
                queue_counts.get((first["queue"], first["cpu"]), 0) == expected_packets,
                "steered chaff did not all reach the target queue and CPU",
            )
    elif expect == "missteered":
        require(False, "missteered expectation requires steered chaff")
    require(
        all(e["observed_ns"] > 0 for e in events)
        and all(a["observed_ns"] <= b["observed_ns"] for a, b in zip(events, events[1:])),
        "target event timestamps are incomplete or unordered",
    )
    protected_actions = {7, 8, 13, 14, 15}
    require(
        first["created_ns"] == first["observed_ns"]
        and all(
            e["created_ns"] == (0 if e["action"] in protected_actions else first["created_ns"])
            for e in warmup
        ),
        "target state changed during warmup",
    )
    warmup_actions = [e["action"] for e in warmup]
    expected_prefix = [16 if sketch_enabled else 3] + [0] * (config["burst"] - 1)
    if protpen_table is None:
        require(
            warmup_actions == expected_prefix + [1] * (warmup_count - config["burst"]),
            "warmup did not show exactly one burst followed by rate drops",
        )
    else:
        drops = warmup_actions[config["burst"] :]
        promoted_at = next((i for i, action in enumerate(drops) if action == 6), None)
        valid_drops = (
            all(action in (1, 9, 10, 11) for action in drops)
            if promoted_at is None
            else all(action in (1, 9, 10, 11) for action in drops[:promoted_at])
            and all(action == 8 for action in drops[promoted_at + 1 :])
        )
        require(
            warmup_actions[: config["burst"]] == expected_prefix and valid_drops,
            "warmup did not show one burst followed by table rate drops",
        )
    blocked = warmup[-1]
    # A full burst's final pass reserves one interval; a later drop exposes its TAT.
    recover_at = max(
        0,
        blocked["prior_tat_ns"]
        + (config["interval_ns"] if warmup_count == config["burst"] else 0)
        - config["tolerance_ns"],
    )
    require(blocked["observed_ns"] < recover_at, "warmup lacks a future recovery bound")
    margin = recover_at - max(e["observed_ns"] for e in retry)
    require(margin > 0, "retry reached victim at or after natural recovery")
    inits = [e for e in events if e["action"] in (3, 16)]
    require(
        stats["initializations"] == len(inits)
        and stats["map_insertions"] == sum(e["inserted"] for e in inits),
        "aggregate initialization audit disagrees with packet evidence",
    )
    require(
        stats["passed"] == sum(e["action"] in (0, 3, 7, 16) for e in events)
        and stats["dropped"]
        == sum(e["action"] in (1, 2, 4, 5, 6, 8, 9, 10, 11, 12, 13, 14, 15) for e in events),
        "aggregate decisions disagree with packet evidence",
    )
    require(
        stats["first_created_ns"] == first["created_ns"]
        and stats["latest_created_ns"] == inits[-1]["created_ns"]
        and stats["first_cpu"] == stats["latest_cpu"] == first["cpu"]
        and stats["first_queue"] == stats["latest_queue"] == first["queue"],
        "aggregate placement or creation audit disagrees with packet evidence",
    )
    reset = (
        retry[0]["action"] in (3, 16)
        and retry[0]["inserted"] == 1
        and retry[0]["created_ns"] == retry[0]["observed_ns"] > first["created_ns"]
        and all(
            e["action"] in (0, 1) and e["created_ns"] == retry[0]["created_ns"] for e in retry[1:]
        )
        and len(inits) == 2
    )
    sketch_protected = (
        sketch_enabled
        and any(e["action"] == 13 for e in retry)
        and all(
            e["action"] in (13, 14)
            and e["created_ns"] == 0
            and (e["action"] == 14 or e["prior_tat_ns"] >= blocked["prior_tat_ns"])
            for e in retry
        )
        and len(inits) == 1
    )
    busy = (
        sketch_enabled
        and all(e["action"] == 14 and e["created_ns"] == 0 for e in retry)
        and len(inits) == 1
    )
    table_protected = (
        protpen_table is not None
        and 6 in warmup_actions
        and all(e["action"] == 8 and e["created_ns"] == 0 for e in retry)
        and len(inits) == 1
    )
    protected = sketch_protected or table_protected
    if protpen_table is None:
        retained = len(inits) == 1 and all(
            e["action"] == 1 and e["created_ns"] == first["created_ns"] for e in retry
        )
    else:
        retained = (
            len(inits) == 1
            and retry[0]["action"] in (1, 6, 9, 10)
            and all(
                (e["action"] in (1, 6, 9, 10) and e["created_ns"] == first["created_ns"])
                or (
                    e["action"] == 8
                    and e["created_ns"] == 0
                    and any(prior["action"] == 6 for prior in retry[:i])
                )
                for i, e in enumerate(retry)
            )
        )
    internal_error = any(e["action"] == 11 for e in retry)
    guard_busy = any(
        e["action"] == 12 or (e["action"] == 10 and e["created_ns"] == 0) for e in retry
    )
    require(
        reset or retained or protected or busy or internal_error or guard_busy,
        "retry does not establish a recognized limiter outcome",
    )
    if config["map_mode"] in (4, 5):
        require(not reset, "unexpected reinsertion in non-evicting control")
    if internal_error:
        limiter_outcome = "internal_error"
    elif guard_busy:
        limiter_outcome = "guard_busy"
    elif busy:
        limiter_outcome = "busy"
    else:
        limiter_outcome = "protected" if protected else "reset" if reset else "retained"
    outcome = (
        "missteered"
        if expect == "missteered" and steering_outcome == "missteered"
        else limiter_outcome
    )
    return {
        "valid": not failures,
        "outcome": "invalid" if failures else outcome,
        "limiter_outcome": limiter_outcome,
        "steering_outcome": steering_outcome,
        "sender_predicted_target_queue": summary["target_queue"],
        "actual_target_queue": first["queue"],
        "chaff_packets_by_queue": dict(sorted(chaff_by_queue.items())),
        "failures": failures,
        "recover_at_ns": recover_at,
        "victim_margin_ns": margin,
        **diagnostics,
        "config": config,
        "target_stats": stats,
    }


def save_json(path, value):
    with Path(path).open("x", encoding="utf-8") as output:
        json.dump(value, output, indent=2)
        output.write("\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--summary", required=True, type=Path)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--program-id", type=int, help="victim XDP program ID from bpftool net")
    source.add_argument("--evidence", type=Path, help="previously saved victim evidence")
    parser.add_argument("--save-evidence", type=Path)
    parser.add_argument("--output", type=Path, help="save machine-readable verification report")
    parser.add_argument(
        "--results-dir",
        type=Path,
        default=RESULTS_DIR,
        help="archive root (default: repository results directory)",
    )
    parser.add_argument(
        "--result-name",
        type=result_name,
        help="descriptive prefix for the archived trial directory",
    )
    parser.add_argument(
        "--expect",
        choices=("reset", "retained", "protected", "busy", "either", "missteered"),
        default="reset",
    )
    args = parser.parse_args()

    summary = evidence = None
    try:
        summary = json.loads(args.summary.read_text())
        evidence = (
            json.loads(args.evidence.read_text()) if args.evidence else capture(args.program_id)
        )
        if args.save_evidence:
            save_json(args.save_evidence, evidence)
        report = evaluate(summary, evidence, args.expect)
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        IndexError,
        struct.error,
        subprocess.CalledProcessError,
    ) as error:
        report = {"valid": False, "outcome": "invalid", "failures": [str(error)]}

    trial_id = summary.get("trial_id") if isinstance(summary, dict) else None
    archive_failed = False
    if type(trial_id) is int and trial_id > 0:
        try:
            directory = f"{args.result_name}-{trial_id}" if args.result_name else str(trial_id)
            destination = args.results_dir / directory
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.mkdir()

            save_json(destination / "summary.json", summary)
            if evidence is not None:
                save_json(destination / "evidence.json", evidence)
            save_json(destination / "verification.json", report)
            print(f"Saved results: {destination}", file=sys.stderr)
        except OSError as error:
            print(f"Could not save results: {error}", file=sys.stderr)
            archive_failed = True

    if args.output:
        save_json(args.output, report)
    print(json.dumps(report, indent=2))
    outcome_matches = args.expect == "either" or args.expect == report["outcome"]
    success = not archive_failed and report["valid"] and outcome_matches
    return 0 if success else 1


if __name__ == "__main__":
    raise SystemExit(main())
