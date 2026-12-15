#!/usr/bin/env python3
"""Verify one bounded live-NIC penalty-sketch contention trial."""

import argparse
from collections import Counter
import json
from pathlib import Path

import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "victim/ratelimit"))
from stats import counters, decode, number, one
from verify_attack import CONFIG_FIELDS
from verify_attack_protected_state import PROTPEN_TABLE_CONFIG_FIELDS, SKETCH_CONFIG_FIELDS
from verify_attack_sender_validation import AUTH_CONFIG_FIELDS

NON_RATE_DROP_FIELDS = ("sketch_busy_drop", "sketch_fail_drop", "contention_drop")
DRIVER_LOSS_HINTS = ("drop", "discard", "miss", "error", "no_buffer", "out_of_buffer")


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def subtraction(before, after):
    keys = set(before) | set(after)
    return {key: after.get(key, 0) - before.get(key, 0) for key in keys}


def link_packets(snapshot, direction):
    return int(snapshot["link"]["stats64"][direction]["packets"])


def link_loss(snapshot, direction):
    values = snapshot["link"]["stats64"][direction]
    return int(values.get("dropped", 0)) + int(values.get("errors", 0))


def packet_counters(evidence):
    global_counts = Counter()
    queue_counts = Counter()
    totals = Counter()
    for map_name, destination in (("rl_stats", global_counts), ("rl_queue_stats", queue_counts)):
        for entry in evidence["maps"][map_name]["entries"]:
            slot = number(entry["key"])
            for value in entry["values"]:
                fields = counters(value["value"])
                cpu = number(value["cpu"])
                destination[slot, cpu] += fields["passed"] + fields["dropped"]
                if map_name == "rl_stats":
                    totals.update(fields)
    return global_counts, queue_counts, totals


def attached_settings(evidence):
    maps = evidence["maps"]

    def value(name, fields, fmt):
        entry = one(maps[name]["entries"])
        if number(entry["key"]) != 0:
            raise ValueError(f"unexpected {name} key")
        return decode(entry["value"], fields, fmt)

    return (
        value("rl_config", CONFIG_FIELDS + SKETCH_CONFIG_FIELDS, "=QQIIIIIIQIIQ"),
        value("rl_protpen_tcfg", PROTPEN_TABLE_CONFIG_FIELDS, "=IIQQ"),
        value("rl_auth_cfg", AUTH_CONFIG_FIELDS, "=QQIHH"),
    )


def driver_loss(delta):
    return {
        name: value
        for name, value in delta.items()
        if value > 0
        and "xdp" not in name.lower()
        and any(hint in name.lower() for hint in DRIVER_LOSS_HINTS)
    }


def interface_loss(delta):
    return {
        name: value
        for name, value in delta.items()
        if value > 0
        and (
            name.endswith("_dropped")
            or name.endswith("_errors")
            or name in ("rx_missed_errors", "rx_nohandler")
        )
    }


def check_attachment(settings, before, after, require):
    limiter = settings["limiter"]
    before_settings = attached_settings(before["xdp_evidence"])
    after_settings = attached_settings(after["xdp_evidence"])
    attached, table, auth = after_settings

    require(before_settings == after_settings, "limiter configuration changed during trial")
    require(
        before["xdp_evidence"]["program"]["id"] == after["xdp_evidence"]["program"]["id"],
        "XDP program changed during trial",
    )

    require(
        attached["rate_pps"] == limiter["rate_pps"]
        and attached["burst"] == limiter["burst"]
        and attached["interval_ns"] == 1_000_000_000 // limiter["rate_pps"]
        and attached["tolerance_ns"] == (limiter["burst"] - 1) * attached["interval_ns"]
        and attached["key_mode"] == 0
        and attached["map_mode"] == 1
        and attached["sketch_rows"] == limiter["sketch_rows"]
        and (not limiter["sketch_rows"] or attached["sketch_columns"] == limiter["sketch_columns"])
        and (
            limiter.get("sketch_seed") is None or attached["sketch_seed"] == limiter["sketch_seed"]
        )
        and table["buckets"] == 0
        and auth["enabled"] == 0,
        "attached limiter differs from live study settings",
    )

    maps = after["xdp_evidence"]["maps"]
    require(
        "rl_sketch_tat" in maps and "rl_sketch_guard" in maps,
        "live study did not use the sketch BPF variant",
    )

    if limiter["sketch_rows"]:
        require(
            maps.get("rl_sketch_tat", {}).get("info", {}).get("max_entries")
            == limiter["sketch_rows"] * limiter["sketch_columns"]
            and maps.get("rl_sketch_guard", {}).get("info", {}).get("max_entries")
            == limiter["sketch_columns"],
            "sketch map dimensions differ from live study settings",
        )

    return attached


def check_sender(settings, sender, require):
    study = settings["live_contention"]
    require(
        sender.get("kind") == "workload" and sender.get("profile") == "source-flows",
        "sender did not use the fixed-source flow workload",
    )
    require(sender.get("interleaved") is True, "multi-flow packets were not interleaved")
    require(sender.get("flows") == study["flows"], "sender flow count differs")
    require(sender.get("flow_seed") == settings["traffic"]["flow_seed"], "sender seed differs")

    require(
        sender.get("intended") == study["packets"] and sender.get("sent") == study["packets"],
        "sender transmission was incomplete",
    )
    require(sender.get("rate_pps") == settings["traffic"]["rate_pps"], "sender rate differs")

    predicted_queues = sender.get("predicted_queues")
    require(
        isinstance(predicted_queues, list) and len(predicted_queues) == study["flows"],
        "sender RSS predictions are incomplete",
    )

    if isinstance(predicted_queues, list):
        predicted_counts = Counter(predicted_queues)
        require(
            len(predicted_counts) == study["expected_active_queues"],
            "generated flows do not predict the intended queue spread",
        )
        if predicted_counts and "maximum_flow_imbalance" in study:
            require(
                max(predicted_counts.values()) - min(predicted_counts.values())
                <= study["maximum_flow_imbalance"],
                "predicted RSS flow imbalance exceeded the configured bound",
            )
    else:
        predicted_counts = Counter()

    return predicted_queues, predicted_counts


def nic_losses(before, after, direction):
    return {
        "link": link_loss(after, direction) - link_loss(before, direction),
        "driver": driver_loss(subtraction(before["driver_stats"], after["driver_stats"])),
        "interface": interface_loss(
            subtraction(before["interface_stats"], after["interface_stats"])
        ),
    }


def relevant_losses(losses, direction):
    opposite = "rx_" if direction == "tx" else "tx_"
    return {name: value for name, value in losses.items() if not name.lower().startswith(opposite)}


def check_queue_spread(
    settings, queue_delta, received, active_queues, predicted_queues, predicted_counts, require
):
    study = settings["live_contention"]
    expected_cpu_by_queue = dict(enumerate(settings["network"]["irq_affinity"]["cpus"]))

    require(
        received >= study["packets"] * study["minimum_received_fraction"],
        "minimum received packet fraction was not achieved",
    )
    require(
        len(active_queues) == study["expected_active_queues"],
        "intended RX queue spread was not achieved",
    )

    if isinstance(predicted_queues, list):
        require(
            set(active_queues) == set(predicted_queues),
            "observed RX queues differ from RSS predictions",
        )

        per_flow = study["packets"] // study["flows"]
        observed_counts = Counter()
        for (queue, _), packets in queue_delta.items():
            observed_counts[queue] += packets
        slack = max(0, study["packets"] - received) + study["maximum_background_packets"]
        require(
            all(
                abs(observed_counts[queue] - flows * per_flow) <= slack
                for queue, flows in predicted_counts.items()
            ),
            "observed RX queue load differs from predicted flow distribution",
        )

    require(
        all(
            expected_cpu_by_queue.get(queue) == cpu
            for (queue, cpu), value in queue_delta.items()
            if value > 0
        ),
        "observed queue-to-CPU placement differs from configured IRQ affinity",
    )


def check_xdp_counters(study, totals, received, require):
    require(
        totals.get("rx", 0) - totals.get("bypassed", 0) == received
        and totals.get("passed", 0) + totals.get("dropped", 0) == received,
        "XDP decision counters do not account for received packets",
    )
    require(
        totals.get("bypassed", 0) <= study["maximum_background_packets"],
        "bypassed background traffic exceeded the configured bound",
    )

    expected_ordinary = (
        totals.get("dropped", 0)
        - totals.get("sketch_rate_drop", 0)
        - sum(totals.get(field, 0) for field in NON_RATE_DROP_FIELDS)
    )
    require(expected_ordinary >= 0, "drop counters overlap or are inconsistent")
    require(
        expected_ordinary == 0,
        "rate-limiter drops show that the matched allowance was insufficient",
    )
    require(
        totals.get("sketch_rate_drop", 0) == 0,
        "sketch rate drops show that the matched allowance was insufficient",
    )
    return expected_ordinary


def check_nic_loss(attacker_loss, victim_loss, all_reached_xdp, require):
    require(
        attacker_loss["link"] == 0 and victim_loss["link"] == 0,
        "link counters report packet loss or errors",
    )

    victim_driver = relevant_losses(victim_loss["driver"], "rx")
    # A steer miss can be unrelated when every trial packet reached XDP.
    if all_reached_xdp:
        victim_driver.pop("rx_steer_missed_packets", None)
    require(
        not relevant_losses(attacker_loss["driver"], "tx")
        and not victim_driver
        and not relevant_losses(attacker_loss["interface"], "tx")
        and not relevant_losses(victim_loss["interface"], "rx"),
        "driver counters report packet loss or errors",
    )


def evaluate(settings, sender, before_victim, after_victim, before_attacker, after_attacker):
    study = settings["live_contention"]
    limiter = settings["limiter"]
    failures = []

    def require(condition, message):
        if not condition:
            failures.append(message)

    attached = check_attachment(settings, before_victim, after_victim, require)
    predicted_queues, predicted_counts = check_sender(settings, sender, require)

    before_global, before_queues, before_totals = packet_counters(before_victim["xdp_evidence"])
    after_global, after_queues, after_totals = packet_counters(after_victim["xdp_evidence"])
    queue_delta = subtraction(before_queues, after_queues)
    global_delta = subtraction(before_global, after_global)
    totals = subtraction(before_totals, after_totals)
    received = sum(queue_delta.values())
    active_queues = sorted(slot for (slot, _), value in queue_delta.items() if value > 0)
    duration_ns = sender.get("duration_ns", 0)
    valid_duration = type(duration_ns) is int and duration_ns > 0
    received_rate = received * 1_000_000_000 / duration_ns if valid_duration else 0
    requested_rate = settings["traffic"]["rate_pps"]

    attacker_tx = link_packets(after_attacker, "tx") - link_packets(before_attacker, "tx")
    victim_rx = link_packets(after_victim, "rx") - link_packets(before_victim, "rx")
    attacker_loss = nic_losses(before_attacker, after_attacker, "tx")
    victim_loss = nic_losses(before_victim, after_victim, "rx")
    background = max(0, victim_rx - received)
    attacker_background = max(0, attacker_tx - study["packets"])

    require(
        all(
            value >= 0
            for value in [*queue_delta.values(), *global_delta.values(), *totals.values()]
        ),
        "XDP counters decreased between snapshots",
    )
    require(sum(global_delta.values()) == received, "global and queue XDP packet counts disagree")
    require(valid_duration, "sender duration is missing or invalid")

    check_queue_spread(
        settings, queue_delta, received, active_queues, predicted_queues, predicted_counts, require
    )

    require(
        background <= study["maximum_background_packets"],
        "background traffic exceeded the configured bound",
    )
    require(attacker_tx >= study["packets"], "attacker NIC TX counters are incomplete")
    require(
        attacker_background <= study["maximum_background_packets"],
        "attacker NIC transmitted unexpected background packets",
    )

    expected_ordinary = check_xdp_counters(study, totals, received, require)

    all_reached_xdp = sender.get("sent") == study[
        "packets"
    ] == attacker_tx == received and victim_rx == totals.get("passed", 0)
    check_nic_loss(attacker_loss, victim_loss, all_reached_xdp, require)

    if not limiter["sketch_rows"]:
        require(
            totals.get("sketch_busy_drop", 0) == 0
            and totals.get("sketch_fail_drop", 0) == 0
            and totals.get("sketch_rate_drop", 0) == 0,
            "sketch counters changed while the sketch was disabled",
        )

    report = {
        "valid": not failures,
        "outcome": "measured" if not failures else "invalid",
        "failures": failures,
        "condition": {
            "sketch_enabled": limiter["sketch_rows"] > 0,
            "queue_count": settings["network"]["queue_count"],
            "flows": study["flows"],
            "requested_rate_pps": requested_rate,
            "seed": settings["traffic"]["flow_seed"],
            "packets": study["packets"],
            "limiter_rate_pps": limiter["rate_pps"],
            "limiter_burst": limiter["burst"],
            "sketch_seed": attached["sketch_seed"] if limiter["sketch_rows"] else None,
        },
        "sender_packets": sender.get("sent"),
        "attacker_nic_tx_packets": attacker_tx,
        "victim_nic_rx_packets": victim_rx,
        "xdp_received_packets": received,
        "xdp_bypassed_packets": totals.get("bypassed", 0),
        "received_rate_pps": received_rate,
        "active_queues": active_queues,
        "predicted_flows_by_queue": dict(sorted(predicted_counts.items())),
        "packets_by_queue_cpu": [
            {"queue": queue, "cpu": cpu, "packets": packets}
            for (queue, cpu), packets in sorted(queue_delta.items())
            if packets
        ],
        "sketch_busy_drop": totals.get("sketch_busy_drop", 0),
        "ordinary_limiter_drops": expected_ordinary,
        "state_contention_drop": totals.get("contention_drop", 0),
        "sketch_rate_drop": totals.get("sketch_rate_drop", 0),
        "sketch_fail_drop": totals.get("sketch_fail_drop", 0),
        "nic_loss": {
            "attacker_link": attacker_loss["link"],
            "victim_link": victim_loss["link"],
            "attacker_driver": attacker_loss["driver"],
            "victim_driver": victim_loss["driver"],
            "attacker_interface": attacker_loss["interface"],
            "victim_interface": victim_loss["interface"],
        },
    }

    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in (
        "settings",
        "sender",
        "before-victim",
        "after-victim",
        "before-attacker",
        "after-attacker",
        "output",
    ):
        parser.add_argument(f"--{name}", required=True, type=Path)
    args = parser.parse_args(argv)

    report = evaluate(
        load(args.settings),
        load(args.sender),
        load(args.before_victim),
        load(args.after_victim),
        load(args.before_attacker),
        load(args.after_attacker),
    )
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return 0 if report["valid"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
