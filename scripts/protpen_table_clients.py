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

MAGIC = b"PTC1"
PACKET = struct.Struct("!4sQI")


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


def send(config, digest, trial_id, validate):
    if validate:
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "victim/ratelimit"))
        from sender_validation import validate_client

        for client in config["clients"]:
            validate_client(client["source"], config["victim_ip"], config["validation_port"])
    start = time.monotonic()
    counts = {}
    failures = []

    def worker(client):
        source = client["source"]
        count = 0
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.bind((source, 0))
                period = client["period_ms"] / 1000
                rounds = int(config["duration_seconds"] / period)
                for step in range(rounds):
                    delay = start + step * period - time.monotonic()
                    if delay > 0:
                        time.sleep(delay)
                    for _ in range(client["packets_per_period"]):
                        payload = PACKET.pack(MAGIC, trial_id, count)
                        if sock.sendto(
                            payload, (config["victim_ip"], config["service_port"])
                        ) != len(payload):
                            raise OSError("short UDP send")
                        count += 1
        except OSError as error:
            failures.append(f"{source}: {error}")
            return
        counts[source] = count

    threads = [threading.Thread(target=worker, args=(client,)) for client in config["clients"]]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    if failures or len(counts) != len(threads):
        raise ValueError("sender failed: " + "; ".join(failures))
    remaining = start + config["duration_seconds"] - time.monotonic()
    if remaining > 0:
        time.sleep(remaining)
    return {
        "version": 1,
        "kind": "protpen-table-client-sent",
        "trial_id": trial_id,
        "config_sha256": digest,
        "elapsed_ns": int((time.monotonic() - start) * 1e9),
        "counts": counts,
    }


def receive(config, digest, trial_id, ready_file):
    sources = {client["source"] for client in config["clients"]}
    seen = {source: set() for source in sources}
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
                magic, observed_trial, sequence = PACKET.unpack(payload)
                if magic != MAGIC or observed_trial != trial_id or peer[0] not in seen:
                    unexpected += 1
                    continue
                if deadline is None:
                    deadline = time.monotonic() + config["duration_seconds"] + 2
                seen[peer[0]].add(sequence)
        finally:
            if ready_file:
                ready_file.unlink(missing_ok=True)
    if deadline is None:
        raise ValueError("no client packets received")
    return {
        "version": 1,
        "kind": "protpen-table-client-received",
        "trial_id": trial_id,
        "config_sha256": digest,
        "counts": {source: len(values) for source, values in seen.items()},
        "unexpected": unexpected,
    }


def compare(config, digest, sent, received, xdp=None, attack=None):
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
    report = {
        "version": 1,
        "kind": "protpen-table-client-service",
        "trial_id": sent["trial_id"],
        "clients": result,
    }
    attack_packets = 0
    if attack is not None:
        if (
            attack.get("schema_version") != 2
            or attack.get("trial_id") != sent["trial_id"]
            or attack.get("target_source") != "10.77.0.2"
            or attack.get("chaff_profile") != "steered"
            or attack.get("within_deadline") is not True
            or xdp is None
        ):
            raise ValueError("attack report does not match the client trial")
        for field in ("warmup_sent", "chaff_sent", "retry_sent"):
            value = attack.get(field)
            if type(value) is not int or value < 0:
                raise ValueError("attack report lacks packet counts")
            attack_packets += value
        if attack_packets == 0:
            raise ValueError("attack report has no packets")
        report["attack_packets"] = attack_packets
    if xdp is not None:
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
        report["xdp_packet_accounting"] = "matched"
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
            )
        else:
            if args.trial_id is None or not 0 < args.trial_id < 1 << 64:
                raise ValueError("send and receive require a positive 64-bit trial ID")
            report = (
                send(config, digest, args.trial_id, args.validate)
                if args.action == "send"
                else receive(config, digest, args.trial_id, args.ready_file)
            )
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    except (OSError, ValueError, KeyError, TypeError, yaml.YAMLError) as error:
        parser.exit(1, f"client workload failed: {error}\n")


if __name__ == "__main__":
    main()
