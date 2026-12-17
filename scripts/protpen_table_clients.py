#!/usr/bin/env python3
"""Measure service for a small, controlled UDP client mix on the lab link."""

import argparse
import hashlib
import ipaddress
import json
import socket
import struct
import sys
import threading
import time
from pathlib import Path

import yaml

MAGIC = b"PTC2"
PACKET = struct.Struct("!4sQII")


def load_config(path):
    raw = path.read_bytes()
    config = yaml.safe_load(raw)
    if not isinstance(config, dict) or set(config) != {
        "version",
        "kind",
        "victim_ip",
        "service_port",
        "validation_port",
        "duration_seconds",
        "clients",
    }:
        raise ValueError("invalid client-workload fields")
    if config["version"] != 1 or config["kind"] != "protpen-table-clients":
        raise ValueError("unsupported client workload")

    victim = ipaddress.IPv4Address(config["victim_ip"])
    if not victim.is_private:
        raise ValueError("victim_ip must be a lab-private IPv4 address")
    for field in ("service_port", "validation_port"):
        if type(config[field]) is not int or not 1024 <= config[field] <= 65535:
            raise ValueError(f"{field} must be 1024..65535")
    if config["service_port"] == config["validation_port"]:
        raise ValueError("service and validation ports must differ")

    duration = config["duration_seconds"]
    if type(duration) is not int or not 1 <= duration <= 120:
        raise ValueError("duration_seconds must be 1..120")
    clients = config["clients"]
    if not isinstance(clients, list) or not 1 <= len(clients) <= 8:
        raise ValueError("clients must contain 1..8 sources")

    sources = set()
    total_packets = 0
    for client in clients:
        if not isinstance(client, dict) or set(client) != {
            "source",
            "class",
            "period_ms",
            "packets_per_period",
        }:
            raise ValueError("each client needs source, class, period_ms, packets_per_period")

        source = ipaddress.IPv4Address(client["source"])
        if source == victim or not source.is_private or str(source) in sources:
            raise ValueError("client sources must be distinct private addresses")
        sources.add(str(source))

        if client["class"] not in ("normal", "over-limit"):
            raise ValueError("client class must be normal or over-limit")
        if (
            type(client["period_ms"]) is not int
            or not 10 <= client["period_ms"] <= 10000
            or type(client["packets_per_period"]) is not int
            or not 1 <= client["packets_per_period"] <= 20
        ):
            raise ValueError("invalid client period or packet count")
        total_packets += (duration * 1000 // client["period_ms"] + 1) * client["packets_per_period"]

    if total_packets > 100000:
        raise ValueError("workload exceeds 100000 packets")
    return config, hashlib.sha256(raw).hexdigest()


def send(config, digest, trial_id, validate, ready_file=None):
    if validate:
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "victim/ratelimit"))
        from sender_validation import validate_client

        for client in config["clients"]:
            validate_client(client["source"], config["victim_ip"], config["validation_port"])
    started = time.monotonic_ns()
    start = started / 1e9
    counts = {}
    by_second = {}
    ports = {}
    failures = []

    def worker(client):
        source = client["source"]
        count = 0
        seconds = [0] * config["duration_seconds"]
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.bind((source, 0))
                # The port decides the client's RX queue
                ports[source] = sock.getsockname()[1]
                period = client["period_ms"] / 1000
                rounds = int(config["duration_seconds"] / period)

                for step in range(rounds):
                    delay = start + step * period - time.monotonic()
                    if delay > 0:
                        time.sleep(delay)
                    for _ in range(client["packets_per_period"]):
                        second = min(
                            config["duration_seconds"] - 1,
                            (time.monotonic_ns() - started) // 1_000_000_000,
                        )
                        payload = PACKET.pack(MAGIC, trial_id, count, second)
                        if sock.sendto(
                            payload, (config["victim_ip"], config["service_port"])
                        ) != len(payload):
                            raise OSError("short UDP send")
                        seconds[second] += 1
                        count += 1
        except OSError as error:
            failures.append(f"{source}: {error}")
            return
        counts[source] = count
        by_second[source] = seconds

    threads = [threading.Thread(target=worker, args=(client,)) for client in config["clients"]]
    if ready_file:
        ready_file.write_text(str(started), encoding="utf-8")

    try:
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        if failures or len(counts) != len(threads):
            raise ValueError("sender failed: " + "; ".join(failures))
        remaining = start + config["duration_seconds"] - time.monotonic()
        if remaining > 0:
            time.sleep(remaining)
    finally:
        if ready_file:
            ready_file.unlink(missing_ok=True)

    return {
        "version": 2,
        "kind": "protpen-table-client-sent",
        "trial_id": trial_id,
        "config_sha256": digest,
        "start_monotonic_ns": started,
        "elapsed_ns": time.monotonic_ns() - started,
        "counts": counts,
        "by_second": by_second,
        "source_ports": ports,
    }


def receive(config, digest, trial_id, ready_file):
    sources = {client["source"] for client in config["clients"]}
    seen = {source: set() for source in sources}
    by_second = {source: [0] * config["duration_seconds"] for source in sources}
    unexpected = 0

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
        sock.bind((config["victim_ip"], config["service_port"]))
        sock.settimeout(0.2)
        if ready_file:
            ready_file.write_text(str(trial_id), encoding="utf-8")

        try:
            startup_deadline = time.monotonic() + 30
            deadline = None
            while time.monotonic() < (deadline or startup_deadline):
                try:
                    payload, peer = sock.recvfrom(256)
                except socket.timeout:
                    continue
                if len(payload) != PACKET.size:
                    unexpected += 1
                    continue

                magic, observed_trial, sequence, second = PACKET.unpack(payload)
                if (
                    magic != MAGIC
                    or observed_trial != trial_id
                    or peer[0] not in seen
                    or second >= config["duration_seconds"]
                ):
                    unexpected += 1
                    continue
                if deadline is None:
                    deadline = time.monotonic() + config["duration_seconds"] + 2
                if sequence not in seen[peer[0]]:
                    seen[peer[0]].add(sequence)
                    by_second[peer[0]][second] += 1
        finally:
            if ready_file:
                ready_file.unlink(missing_ok=True)

    if deadline is None:
        raise ValueError("no client packets received")
    return {
        "version": 2,
        "kind": "protpen-table-client-received",
        "trial_id": trial_id,
        "config_sha256": digest,
        "counts": {source: len(values) for source, values in seen.items()},
        "by_second": by_second,
        "unexpected": unexpected,
    }


def check_reports(config, digest, sent, received):
    if (
        sent.get("kind") != "protpen-table-client-sent"
        or received.get("kind") != "protpen-table-client-received"
        or sent.get("trial_id") != received.get("trial_id")
        or sent.get("config_sha256") != digest
        or received.get("config_sha256") != digest
        or received.get("unexpected") != 0
    ):
        raise ValueError("client reports have different trials, configurations, or traffic")

    sources = {client["source"] for client in config["clients"]}
    if set(sent["counts"]) != sources or set(received["counts"]) != sources:
        raise ValueError("client reports do not cover the configured sources")
    elapsed_ns = sent.get("elapsed_ns")
    if type(elapsed_ns) is not int or elapsed_ns <= 0:
        raise ValueError("sender elapsed time is missing")

    timed = (
        sent.get("version") == 2
        or received.get("version") == 2
        or "by_second" in sent
        or "by_second" in received
    )
    if timed and (
        sent.get("version") != 2
        or received.get("version") != 2
        or set(sent.get("by_second", {})) != sources
        or set(received.get("by_second", {})) != sources
    ):
        raise ValueError("client time bins are incomplete")
    return sources, elapsed_ns, timed


def client_service(config, sent, received, elapsed_ns, timed):
    result = []
    for client in config["clients"]:
        source = client["source"]
        offered = sent["counts"].get(source)
        admitted = received["counts"].get(source)
        if (
            type(offered) is not int
            or type(admitted) is not int
            or offered < 1
            or not 0 <= admitted <= offered
        ):
            raise ValueError(f"invalid packet counts for {source}")

        result.append(
            {
                "source": source,
                "class": client["class"],
                "sent": offered,
                "received": admitted,
                "service_fraction": admitted / offered,
                "offered_pps": offered * 1e9 / elapsed_ns,
                "received_pps": admitted * 1e9 / elapsed_ns,
            }
        )

        if timed:
            sent_bins = sent["by_second"][source]
            received_bins = received["by_second"][source]
            if (
                len(sent_bins) != config["duration_seconds"]
                or len(received_bins) != config["duration_seconds"]
                or any(
                    type(a) is not int or type(b) is not int or not 0 <= b <= a
                    for a, b in zip(sent_bins, received_bins)
                )
                or sum(sent_bins) != offered
                or sum(received_bins) != admitted
            ):
                raise ValueError(f"client time bins disagree for {source}")
            result[-1]["sent_by_second"] = sent_bins
            result[-1]["received_by_second"] = received_bins
    return result


def service_windows(config, sent, result, start, end):
    """Split each client's service into the seconds before, during and after a load."""
    client_start = sent.get("start_monotonic_ns")
    if (
        type(client_start) is not int
        or type(start) is not int
        or type(end) is not int
        or not client_start + 5_000_000_000
        <= start
        < end
        <= client_start + (config["duration_seconds"] - 5) * 1_000_000_000
    ):
        raise ValueError("load is outside client window")

    first = (start - client_start) // 1_000_000_000
    last = (end - client_start - 1) // 1_000_000_000
    windows = {
        "before": range(first),
        "overlap": range(first, last + 1),
        "after": range(last + 1, config["duration_seconds"]),
    }
    for client in result:
        client["windows"] = {}
        for name, seconds in windows.items():
            offered = sum(client["sent_by_second"][i] for i in seconds)
            admitted = sum(client["received_by_second"][i] for i in seconds)
            client["windows"][name] = {
                "sent": offered,
                "received": admitted,
                "service_fraction": admitted / offered if offered else None,
            }

    return {
        "start_after_client_ms": (start - client_start) / 1e6,
        "end_after_client_ms": (end - client_start) / 1e6,
        "overlapping_seconds": list(range(first, last + 1)),
    }


def pressure_windows(config, sent, pressure, result):
    workload = pressure.get("configuration", {})
    if (
        not isinstance(workload, dict)
        or pressure.get("kind") != "protpen-table-paced-pressure"
        or pressure.get("trial_id") != sent["trial_id"]
        or workload.get("profile") != "random"
        or workload.get("victim_ip") != config["victim_ip"]
        or workload.get("sender_ip") != "10.77.0.2"
        or workload.get("keys") != 20000
        or workload.get("packets_per_key") != 1
        or workload.get("rate_pps") != 10000
        or workload.get("destination_port") != 12346
        or workload.get("workers") != 1
        or type(pressure.get("sent")) is not int
        or pressure["sent"] != 20000
    ):
        raise ValueError("paced pressure is unmatched")
    start, end = pressure.get("start_monotonic_ns"), pressure.get("end_monotonic_ns")
    return {"sent": pressure["sent"], **service_windows(config, sent, result, start, end)}


def attack_packet_count(sent, attack, xdp):
    if (
        attack.get("schema_version") != 2
        or attack.get("trial_id") != sent["trial_id"]
        or attack.get("target_source") != "10.77.0.2"
        or attack.get("chaff_profile") != "steered"
        or attack.get("within_deadline") is not True
        or xdp is None
    ):
        raise ValueError("attack report does not match the client trial")

    # Summaries written before prefill and during-chaff packets lack those counts
    counts = [attack.get(field) for field in ("warmup_sent", "chaff_sent", "retry_sent")]
    counts += [attack.get(field, 0) for field in ("prefill_sent", "during_sent")]
    if any(type(value) is not int or value < 0 for value in counts):
        raise ValueError("attack report lacks packet counts")
    attack_packets = sum(counts)
    if attack_packets == 0:
        raise ValueError("attack report has no packets")
    return attack_packets


def check_xdp_accounting(report, result, sources, xdp, attack_packets):
    totals = xdp["totals"]
    observations = xdp["clients"]
    if (
        xdp.get("kind") != "protpen-table-live-nic"
        or totals["rx"] - totals["bypassed"]
        != sum(client["sent"] for client in result) + attack_packets
        or set(observations) != sources
    ):
        raise ValueError("sender, receiver, and XDP packet counts disagree")

    for client in result:
        observed = observations[client["source"]]
        passed, dropped = observed["passed"], observed["dropped"]
        if (
            type(passed) is not int
            or type(dropped) is not int
            or passed < client["received"]
            or dropped < 0
            or passed + dropped != client["sent"]
        ):
            raise ValueError("client XDP decisions disagree with sender and receiver")

        client["xdp_passed"] = passed
        client["xdp_dropped"] = dropped
        client["post_xdp_loss"] = passed - client["received"]

    # The decisions left after the clients' belong to the timed load
    for load in ("pressure", "attack"):
        if load in report:
            passed = totals["passed"] - sum(client["xdp_passed"] for client in result)
            dropped = totals["dropped"] - sum(client["xdp_dropped"] for client in result)
            if passed < 0 or dropped < 0 or passed + dropped != attack_packets:
                raise ValueError(f"{load} XDP decisions disagree with sender")
            report[load].update(xdp_passed=passed, xdp_dropped=dropped)
    report["xdp_packet_accounting"] = "matched"


def compare(config, digest, sent, received, xdp=None, attack=None, pressure=None):
    sources, elapsed_ns, timed = check_reports(config, digest, sent, received)
    result = client_service(config, sent, received, elapsed_ns, timed)
    report = {
        "version": 2 if timed else 1,
        "kind": "protpen-table-client-service",
        "trial_id": sent["trial_id"],
        "clients": result,
    }

    attack_packets = 0
    if pressure is not None:
        if attack is not None or not timed or xdp is None:
            raise ValueError("paced pressure requires timed clients and XDP evidence")
        report["pressure"] = pressure_windows(config, sent, pressure, result)
        attack_packets = pressure["sent"]
    if attack is not None:
        attack_packets = attack_packet_count(sent, attack, xdp)
        report["attack_packets"] = attack_packets
        if timed:
            start, end = attack.get("start_ns"), attack.get("retry_end_ns")
            report["attack"] = service_windows(config, sent, result, start, end)

    if xdp is not None:
        check_xdp_accounting(report, result, sources, xdp, attack_packets)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("send", "receive", "compare"))
    parser.add_argument("configuration", type=Path)
    parser.add_argument("--trial-id", type=int)
    parser.add_argument("--validate", action="store_true")
    parser.add_argument("--ready-file", type=Path)
    parser.add_argument("--sent", type=Path)
    parser.add_argument("--received", type=Path)
    parser.add_argument("--xdp-report", type=Path)
    parser.add_argument("--attack-summary", type=Path)
    parser.add_argument("--pressure-report", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    try:
        config, digest = load_config(args.configuration)

        if args.action == "compare":
            if not args.sent or not args.received:
                raise ValueError("compare requires --sent and --received")
            report = compare(
                config,
                digest,
                json.loads(args.sent.read_text(encoding="utf-8")),
                json.loads(args.received.read_text(encoding="utf-8")),
                json.loads(args.xdp_report.read_text(encoding="utf-8"))
                if args.xdp_report
                else None,
                json.loads(args.attack_summary.read_text(encoding="utf-8"))
                if args.attack_summary
                else None,
                json.loads(args.pressure_report.read_text(encoding="utf-8"))
                if args.pressure_report
                else None,
            )
        else:
            if args.trial_id is None or not 0 < args.trial_id < 1 << 64:
                raise ValueError("send and receive require a positive 64-bit trial ID")
            report = (
                send(config, digest, args.trial_id, args.validate, args.ready_file)
                if args.action == "send"
                else receive(config, digest, args.trial_id, args.ready_file)
            )

        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    except (OSError, ValueError, KeyError, TypeError, yaml.YAMLError) as error:
        parser.exit(1, f"client workload failed: {error}\n")


if __name__ == "__main__":
    main()
