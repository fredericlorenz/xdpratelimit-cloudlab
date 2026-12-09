#!/usr/bin/env python3
"""Derive fresh candidate schedules from an empirically ranked eviction set."""

import argparse
import ipaddress
import json
import random
from pathlib import Path


def ipv4_number(value):
    return int(ipaddress.IPv4Address(value))


def fit_source_projection(tuples, network, destination="10.77.0.1"):
    """Fit an XOR basis that maps source-address deltas to port deltas."""
    pool = ipaddress.IPv4Network(network, strict=True)
    destination = str(ipaddress.IPv4Address(destination))
    if len(tuples) < 2:
        raise ValueError("at least two ranked tuples are required")

    base = tuples[0]
    destination_port = int(base["destination_port"])
    base_ip = ipv4_number(base["source"])
    base_port = int(base["source_port"])
    basis = {}
    port_nullspace_deltas = set()

    for item in tuples:
        address = ipaddress.IPv4Address(item["source"])
        port = int(item["source_port"])
        if address not in pool or not 1 <= port <= 65535:
            raise ValueError("ranked source or port is outside the selected pool")
        if int(item["destination_port"]) != destination_port:
            raise ValueError("all ranked tuples must use one destination port")

        source_delta = int(address) ^ base_ip
        port_delta = port ^ base_port
        while source_delta:
            pivot = source_delta.bit_length() - 1
            if pivot not in basis:
                basis[pivot] = {
                    "source_delta": source_delta,
                    "port_delta": port_delta,
                }
                break

            source_delta ^= basis[pivot]["source_delta"]
            port_delta ^= basis[pivot]["port_delta"]

        if source_delta == 0 and port_delta:
            port_nullspace_deltas.add(port_delta)

    return {
        "schema_version": 1,
        "model_type": "empirical_affine_rank_projection",
        "evidence": "ranked_batch_candidates_without_individual_queue_labels",
        "validation_status": "unvalidated",
        "source_network": str(pool),
        "destination": destination,
        "destination_port": destination_port,
        "base_source": base["source"],
        "base_source_port": base_port,
        "source_projection_rank": len(basis),
        "source_address_bits": 32 - pool.prefixlen,
        "basis": [basis[pivot] for pivot in sorted(basis, reverse=True)],
        "port_nullspace_deltas": sorted(port_nullspace_deltas),
        "training_tuples": tuples,
    }


def predict_port(model, source):
    address = ipaddress.IPv4Address(source)
    if address not in ipaddress.IPv4Network(model["source_network"]):
        raise ValueError(f"source {source} is outside the model network")

    source_delta = int(address) ^ ipv4_number(model["base_source"])
    port = int(model["base_source_port"])
    basis = {
        row["source_delta"].bit_length() - 1: row
        for row in model["basis"]
    }

    while source_delta:
        pivot = source_delta.bit_length() - 1
        if pivot not in basis:
            raise ValueError(f"source {source} is outside the observed affine span")

        row = basis[pivot]
        source_delta ^= row["source_delta"]
        port ^= row["port_delta"]

    if port == 0:
        alternatives = model.get("port_nullspace_deltas", [])
        if not alternatives:
            raise ValueError(f"model predicts an invalid source port for {source}")
        port = alternatives[0]

    return port


def predicted_and_control_tuples(model, sources, seed):
    if len(set(sources)) != len(sources):
        raise ValueError("source addresses must be distinct")

    rng = random.Random(seed)
    predicted = []
    controls = []
    for source in sources:
        address = str(ipaddress.IPv4Address(source))
        port = predict_port(model, address)
        control_port = rng.randrange(1024, 65536)
        if control_port == port:
            control_port = 1024 if port != 1024 else 1025

        common = {
            "source": address,
            "destination_port": model["destination_port"],
        }
        predicted.append({**common, "source_port": port})
        controls.append({**common, "source_port": control_port})

    return predicted, controls


def select_holdout(model, count, seed, excluded_sources=()):
    pool = ipaddress.IPv4Network(model["source_network"])
    occupied = {
        item["source"] for item in model["training_tuples"]
    } | set(excluded_sources)
    rng = random.Random(seed)
    offsets = list(range(1, pool.num_addresses - 1))
    rng.shuffle(offsets)

    sources = []
    for offset in offsets:
        source = str(pool.network_address + offset)
        if source in occupied:
            continue

        try:
            predict_port(model, source)
        except ValueError:
            continue

        sources.append(source)
        if len(sources) == count:
            return predicted_and_control_tuples(model, sources, seed)

    raise ValueError(f"only {len(sources)} fresh sources are covered by the model")


def packet_schedule(name, tuples, repeats):
    return {
        "schema_version": 1,
        "name": name,
        "packet_sequence": [item for item in tuples for _ in range(repeats)],
    }


def save(path, document):
    with Path(path).open("x", encoding="utf-8") as target:
        json.dump(document, target, indent=2)
        target.write("\n")


def parser():
    cli = argparse.ArgumentParser(description=__doc__)
    inputs = cli.add_mutually_exclusive_group(required=True)
    inputs.add_argument("--rank-result", type=Path)
    inputs.add_argument("--model-input", type=Path)
    cli.add_argument("--source-network", default="10.100.0.0/16")
    cli.add_argument("--destination", default="10.77.0.1")
    cli.add_argument("--source-address", action="append", default=[])
    cli.add_argument("--count", type=int, default=24)
    cli.add_argument("--seed", type=int, default=1)
    cli.add_argument("--packets-per-key", type=int, default=2)
    cli.add_argument("--model-output", type=Path)
    cli.add_argument("--predicted-schedule", type=Path, required=True)
    cli.add_argument("--control-schedule", type=Path)
    return cli


def validate_arguments(args):
    if args.count < 1:
        raise ValueError("source count must be positive")
    if args.packets_per_key < 1:
        raise ValueError("packets per key must be positive")


def load_model(args):
    if args.rank_result:
        result = json.loads(args.rank_result.read_text(encoding="utf-8"))
        if result.get("status") != "complete" or not result.get("selected_set"):
            raise ValueError("rank result lacks a completed selected set")
        if args.model_output is None:
            raise ValueError("fitting requires --model-output")

        model = fit_source_projection(
            result["selected_set"], args.source_network, args.destination)
        model["source_result"] = str(args.rank_result)
        return model

    model = json.loads(args.model_input.read_text(encoding="utf-8"))
    if (model.get("schema_version") != 1 or
            model.get("model_type") != "empirical_affine_rank_projection"):
        raise ValueError("unsupported rank-generalization model")
    return model


def main(argv=None):
    cli = parser()
    args = cli.parse_args(argv)

    try:
        validate_arguments(args)
        model = load_model(args)
        if args.source_address:
            predicted, controls = predicted_and_control_tuples(
                model, args.source_address, args.seed)
        else:
            predicted, controls = select_holdout(model, args.count, args.seed)

        model["holdout_sources"] = [item["source"] for item in predicted]
        model["holdout_seed"] = args.seed
        if args.model_output:
            save(args.model_output, model)

        save(
            args.predicted_schedule,
            packet_schedule("rank-predicted", predicted, args.packets_per_key),
        )
        if args.control_schedule:
            save(
                args.control_schedule,
                packet_schedule("random-port-control", controls, args.packets_per_key),
            )
    except (OSError, KeyError, ValueError, json.JSONDecodeError) as error:
        cli.error(str(error))

    print(
        f"rank={model['source_projection_rank']}/{model['source_address_bits']}, "
        f"sources={len(predicted)}, status={model['validation_status']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
