#!/usr/bin/env python3
"""Measure reset probability for fresh, uniformly random identity sets."""

import argparse
import hashlib
import ipaddress
import json
import random
import sys
from pathlib import Path

from no_key_attack.network_oracle import NetworkOracle, addresses, candidates
from no_key_attack.oracle_profile import (add_profile_options,
                                          resolve_oracle_settings,
                                          settings_document)


def identity_digest(flows):
    text = "\n".join(f"{flow.source},{flow.source_port},{flow.destination_port}"
                     for flow in flows)
    return hashlib.sha256(text.encode()).hexdigest()


def parser():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--source-network", default="10.100.0.0/16")
    cli.add_argument("--count", type=int, action="append", required=True)
    cli.add_argument("--trials", type=int, default=100)
    cli.add_argument("--seed", type=int, default=1)
    cli.add_argument("--interface")
    cli.add_argument("--source")
    cli.add_argument("--source-port", type=int)
    cli.add_argument("--destination")
    cli.add_argument("--destination-port", type=int)
    cli.add_argument("--chaff-port", type=int)
    cli.add_argument("--flush-network")
    cli.add_argument("--flush-keys", type=int)
    add_profile_options(cli)
    cli.add_argument("--output", type=Path, required=True)
    return cli


def validate_arguments(args):
    if args.trials < 1:
        raise ValueError("trial count must be positive")
    if any(count < 1 for count in args.count):
        raise ValueError("identity counts must be positive")
    if len(args.count) != len(set(args.count)):
        raise ValueError("identity counts must be distinct")


def validate_source_pools(args, settings):
    source_network = addresses(args.source_network)
    flush_network = addresses(settings.flush_network)
    if source_network.overlaps(flush_network):
        raise ValueError("source and flush networks must not overlap")

    endpoints = (ipaddress.ip_address(settings.source),
                 ipaddress.ip_address(settings.destination))
    if any(address in source_network for address in endpoints):
        raise ValueError("source network must not contain either endpoint")
    if max(args.count) > source_network.num_addresses - 2:
        raise ValueError("identity count exceeds usable source addresses")


def new_result(args, settings):
    return {
        "schema_version": 1,
        "method": "fresh-random-identity-sweep",
        "status": "running",
        "error": None,
        "source_network": args.source_network,
        "counts": args.count,
        "trials_per_count": args.trials,
        "seed": args.seed,
        "trials": [],
        "oracle_settings": settings_document(settings),
    }


def run_sweep(args, settings, oracle, result):
    rng = random.Random(args.seed)

    for block in range(1, args.trials + 1):
        order = list(args.count)
        rng.shuffle(order)

        for count in order:
            trial_seed = rng.getrandbits(64)
            flows = candidates(
                args.source_network, count, trial_seed, settings.chaff_port)
            admitted = bool(oracle.trial(flows, f"blind-{count}"))
            result["trials"].append({
                "block": block,
                "count": count,
                "trial_seed": trial_seed,
                "identity_sha256": identity_digest(flows),
                "admitted": admitted,
            })

        admissions = {
            count: sum(row["admitted"] for row in result["trials"]
                       if row["count"] == count)
            for count in args.count
        }
        print(f"block {block}/{args.trials}: {admissions}", flush=True)

    result["status"] = "complete"


def write_result(path, result):
    with path.open("x", encoding="utf-8") as target:
        json.dump(result, target, indent=2)
        target.write("\n")


def main(argv=None):
    cli = parser()
    args = cli.parse_args(argv)

    try:
        validate_arguments(args)
        settings = resolve_oracle_settings(args, defaults={"seed": args.seed})
        validate_source_pools(args, settings)
    except (OSError, ValueError, KeyError) as error:
        cli.error(str(error))

    result = new_result(args, settings)
    oracle = None

    try:
        oracle = NetworkOracle(settings)
        run_sweep(args, settings, oracle, result)
    except Exception as error:
        result["status"] = "failed"
        result["error"] = str(error)
    finally:
        if oracle is not None:
            result["packets_sent"] = oracle.sent_packets
            result["oracle_trials"] = len(oracle.trials)
            result["flush_sources_used"] = oracle.flush_cursor - 1
            oracle.close()

        write_result(args.output, result)

    if result["error"]:
        print(f"blind sweep failed: {result['error']}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
