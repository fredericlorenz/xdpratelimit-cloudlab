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

from stats import counters, decode, number, one
from verify_attack_protected_state import (
    SKETCH_CONFIG_FIELDS,
    check_protpen_table,
    check_sketch_config,
    protpen_table_evidence,
    retry_sketch_busy,
    retry_sketch_protected,
    retry_table_protected,
    retry_table_retained,
    sketch_diagnostics,
    valid_table_warmup_drops,
)
from verify_attack_sender_validation import admission_diagnostics, admission_evidence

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
EVENT_FORMAT = "=QQQIIII"

# Archived evidence from limiters that tagged timing probes has four more fields per event
TAGGED_EVENT_FORMAT = EVENT_FORMAT + "IIII"

MAP_MODES = (
    "shared-global",
    "shared-local",
    "percpu-global",
    "percpu-local",
    "hash-shared",
    "hash-percpu",
)
RESULTS_DIR = Path(__file__).resolve().parents[2] / "results"
# Summaries written before prefill and during-chaff packets lack those phases
SENDER_PHASES = ("prefill", "warmup", "chaff", "during", "retry")


def result_name(value):
    if len(value) > 160 or "__" in value or not re.fullmatch(r"[A-Za-z0-9_-]+", value):
        raise argparse.ArgumentTypeError(
            "result name must contain only letters, digits, hyphens and single underscores"
        )
    return value


def decode_target_stats(value):
    return decode(value, FIELDS, "=QQQQQQIIIIQQ")


def decode_event(value):
    if not isinstance(value, dict):
        raw = bytes(int(byte, 16) if isinstance(byte, str) else byte for byte in value)
        if len(raw) == struct.calcsize(TAGGED_EVENT_FORMAT):
            return dict(zip(EVENT_FIELDS, struct.unpack_from(EVENT_FORMAT, raw)))
    return decode(value, EVENT_FIELDS, EVENT_FORMAT)


def bpf(*args):
    result = subprocess.run(
        ["bpftool", "-j", *map(str, args)], check=True, capture_output=True, text=True
    )
    return json.loads(result.stdout)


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
    event_slots = {number(e["key"]): decode_event(e["value"]) for e in maps["rl_events"]["entries"]}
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


def check_configuration(summary, config, require):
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


def sent(summary, phase):
    return summary.get(f"{phase}_sent", 0)


def check_sender_phases(summary, config, events, require):
    for phase in SENDER_PHASES:
        require(
            sent(summary, phase) == summary.get(f"{phase}_intended", 0),
            f"{phase} transmission was incomplete",
        )
    require(summary["within_deadline"] is True, "sender exceeded its diagnostic deadline")

    times = [summary[k] for k in ("start_ns", "warmup_end_ns", "chaff_end_ns", "retry_end_ns")]
    require(times[0] > 0 and times == sorted(times), "invalid sender phase timestamps")
    require(times[-1] - times[1] <= summary["deadline_ns"], "inconsistent sender deadline")
    warmup_count, retry_count = summary["warmup_sent"], summary["retry_sent"]
    require(warmup_count >= config["burst"] and retry_count > 0, "warmup must exhaust the burst")
    target_count = warmup_count + sent(summary, "during") + retry_count
    require(
        len(events) == target_count,
        "missing or extra target packets; phase assignment is ambiguous",
    )
    return warmup_count, target_count


def packet_diagnostics(maps, events, target_packets, expected_packets, global_counts, queue_counts):
    return {
        "expected_target_packets": target_packets,
        "observed_target_packets": len(events),
        "expected_ipv4_packets": expected_packets,
        "observed_ipv4_packets": sum(global_counts.values()),
        "observed_queue_ipv4_packets": sum(queue_counts.values()),
        "state_insert_failures": sum(
            counters(cpu["value"])["insert_fail"]
            for entry in maps["rl_stats"]["entries"]
            for cpu in entry["values"]
        ),
        "victim_packets_by_queue_cpu": [
            {"queue": queue, "cpu": cpu, "packets": count}
            for (queue, cpu), count in sorted(queue_counts.items())
            if count
        ],
    }


def check_packet_counts(global_counts, queue_counts, expected_packets, require):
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


def check_steering(summary, events, queue_counts, expected_packets, expect, require):
    first = events[0]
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
    prefill = sent(summary, "prefill")
    require(
        sum(chaff_by_queue.values()) == summary["chaff_sent"] + prefill,
        "queue counters do not account for all chaff and prefill packets",
    )
    # The sender steers every prefill packet to the target queue
    require(chaff_by_queue[first["queue"]] >= prefill, "prefill did not all reach the target queue")
    chaff_by_queue[first["queue"]] -= prefill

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
    return chaff_by_queue, steering_outcome


def check_warmup(config, events, warmup, sketch_enabled, protpen_table, require):
    first = warmup[0]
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
            warmup_actions == expected_prefix + [1] * (len(warmup) - config["burst"]),
            "warmup did not show exactly one burst followed by rate drops",
        )
    else:
        require(
            warmup_actions[: config["burst"]] == expected_prefix
            and valid_table_warmup_drops(warmup_actions[config["burst"] :]),
            "warmup did not show one burst followed by table rate drops",
        )


def retained_tat(config, warmup):
    blocked = warmup[-1]
    # A full burst's final pass reserves one interval; a later drop exposes its TAT.
    return blocked["prior_tat_ns"] + (
        config["interval_ns"] if len(warmup) == config["burst"] else 0
    )


def recovery_bound(config, warmup, retry, require):
    recover_at = max(0, retained_tat(config, warmup) - config["tolerance_ns"])
    require(warmup[-1]["observed_ns"] < recover_at, "warmup lacks a future recovery bound")
    margin = recover_at - max(e["observed_ns"] for e in retry)
    return recover_at, margin


def retained_decisions(config, warmup, retry):
    """Replay the retry against the allowance the target had before the chaff."""
    tat = retained_tat(config, warmup)
    decisions = []
    for event in retry:
        passes = event["observed_ns"] >= max(0, tat - config["tolerance_ns"])
        if passes:
            tat = max(tat, event["observed_ns"]) + config["interval_ns"]
        decisions.append(passes)
    return decisions


def reset_count(first, retry):
    """Count fresh reinsertions, or return None if a packet did not use the target's state."""
    created, resets = first["created_ns"], 0
    for event in retry:
        if (
            event["action"] in (3, 16)
            and event["inserted"] == 1
            and event["created_ns"] == event["observed_ns"] > created
        ):
            created, resets = event["created_ns"], resets + 1
        elif event["action"] not in (0, 1) or event["created_ns"] != created:
            return None
    return resets


def check_aggregate_stats(stats, events, inits, require):
    first = events[0]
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


def classify_retry(
    config, warmup, retry, inits, retained_passes, sketch_enabled, protpen_table, require
):
    first, blocked = warmup[0], warmup[-1]
    warmup_actions = [e["action"] for e in warmup]
    # Each reset starts a fresh state that the following packets use until the next reset
    resets = reset_count(first, retry)
    reset = bool(resets) and len(inits) == 1 + resets

    sketch_protected = sketch_enabled and retry_sketch_protected(retry, blocked, inits)
    busy = sketch_enabled and retry_sketch_busy(retry, inits)
    table_protected = protpen_table is not None and retry_table_protected(
        warmup_actions, retry, inits
    )
    protected = sketch_protected or table_protected

    if protpen_table is None:
        # The retained state decides each retry as it would have without the chaff
        retained = len(inits) == 1 and all(
            e["action"] == (0 if passes else 1) and e["created_ns"] == first["created_ns"]
            for e, passes in zip(retry, retained_passes)
        )
    else:
        retained = retry_table_retained(retry, first, inits)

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
        return "internal_error"
    if guard_busy:
        return "guard_busy"
    if busy:
        return "busy"
    return "protected" if protected else "reset" if reset else "retained"


def evaluate(summary, evidence, expect="either"):
    """Separate invalid trials from limiter outcomes and RSS steering outcomes."""
    config, stats, events = unpack_evidence(evidence)
    maps = evidence["maps"]
    failures = []

    def require(condition, message):
        if not condition:
            failures.append(message)

    check_configuration(summary, config, require)
    sketch_enabled = config["sketch_rows"] > 0
    if sketch_enabled:
        check_sketch_config(config, maps, require)
    warmup_count, target_count = check_sender_phases(summary, config, events, require)

    expected_packets = target_count + summary["chaff_sent"] + sent(summary, "prefill")
    global_counts = packet_counts(maps["rl_stats"]["entries"])
    queue_counts = packet_counts(maps["rl_queue_stats"]["entries"])
    admission = admission_evidence(maps)
    protpen_table = protpen_table_evidence(maps)
    require(
        not (sketch_enabled and protpen_table is not None),
        "sketch and protected table cannot both be enabled",
    )

    diagnostics = packet_diagnostics(
        maps, events, target_count, expected_packets, global_counts, queue_counts
    )
    if sketch_enabled:
        diagnostics.update(sketch_diagnostics(maps, events, require))
    check_packet_counts(global_counts, queue_counts, expected_packets, require)

    if admission is not None:
        diagnostics.update(admission_diagnostics(admission, maps, summary, require))
    if protpen_table is not None:
        diagnostics["protpen_table"] = protpen_table
        check_protpen_table(protpen_table, config, events, require)

    # Prefill, during-chaff and cycle phases are only classified without protected state
    phases = summary.get("cycles", 1) != 1 or sent(summary, "prefill") or sent(summary, "during")
    require(
        not phases or (not sketch_enabled and protpen_table is None and admission is None),
        "attack phases require a limiter without sketch, table or sender validation",
    )

    if failures:
        return {"valid": False, "outcome": "invalid", "failures": failures, **diagnostics}

    # retry holds every target packet after the warmup, including those during the chaff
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

    chaff_by_queue, steering_outcome = check_steering(
        summary, events, queue_counts, expected_packets, expect, require
    )
    check_warmup(config, events, warmup, sketch_enabled, protpen_table, require)
    recover_at, margin = recovery_bound(config, warmup, retry, require)
    # Protection is only tested by a retry that the original allowance would still block
    if sketch_enabled or protpen_table is not None:
        require(margin > 0, "retry reached victim at or after natural recovery")
    retained_passes = retained_decisions(config, warmup, retry)

    inits = [e for e in events if e["action"] in (3, 16)]
    check_aggregate_stats(stats, events, inits, require)
    limiter_outcome = classify_retry(
        config, warmup, retry, inits, retained_passes, sketch_enabled, protpen_table, require
    )
    admitted = [e["action"] in (0, 3, 7, 16) for e in retry]
    # A premature admission passes a retry that the original allowance would have dropped
    premature = sum(passed and not passes for passed, passes in zip(admitted, retained_passes))
    # The excess over the configured rate also subtracts retries that only the original passes
    excess = sum(admitted) - sum(retained_passes)
    attack_ns = retry[-1]["observed_ns"] - warmup[-1]["observed_ns"]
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
        "resets": reset_count(first, retry) or 0,
        "premature_admissions": premature,
        "admissions": sum(admitted),
        "retained_admissions": sum(retained_passes),
        "excess_admissions": excess,
        "attack_ns": attack_ns,
        "excess_pps": round(excess * 1e9 / attack_ns, 1) if attack_ns > 0 else None,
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
