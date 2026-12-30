#!/usr/bin/env python3
"""Label a no-key trial's flows with their true RSS queues from the saved victim RSS state.

The attacker never receives rss.conf. This offline check uses it only to confirm what the
attack learned. The queues of the target, the working set, the ranked set, the class-model
sets and the blind random sets and how well each screened class model matches the real queues.
"""

import argparse
import ipaddress
import json
import math
import random
import statistics
import sys
from collections import Counter
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPOSITORY_ROOT / "attacker/trafficgen"))

from no_key_attack.blind_sweep import identity_digest  # noqa: E402
from no_key_attack.network_oracle import candidates  # noqa: E402
from no_key_attack.rss_class_model import make_schedules, syndrome, tuple_vector  # noqa: E402

# Random tuples per class model for its class-to-queue agreement
MODEL_SAMPLES = 4096


class RSS:
    """Predict receive queues as attacker/trafficgen/rss.c does."""

    def __init__(self, path):
        fields = dict(line.split("=", 1) for line in path.read_text(encoding="ascii").split())
        key = bytes(int(byte, 16) for byte in fields["key"].split(":"))
        if len(key) < 16:
            raise ValueError("RSS key is shorter than the 12-byte IPv4 tuple plus 4 bytes")

        self.table = [int(queue) for queue in fields["indir"].split(",")]
        self.transform = fields.get("xfrm", "none")
        if self.transform not in ("none", "symmetric-or-xor"):
            raise ValueError(f"unsupported RSS input transform {self.transform}")

        # Input bit i selects the 32-bit key window that starts at key bit i
        bits = int.from_bytes(key, "big")
        width = len(key) * 8
        self.windows = [(bits >> (width - 32 - i)) & 0xFFFFFFFF for i in range(96)]

    def hash(self, source, destination, source_port, destination_port):
        value = source << 64 | destination << 32 | source_port << 16 | destination_port
        result = 0
        for i, window in enumerate(self.windows):
            if value >> (95 - i) & 1:
                result ^= window
        return result

    def queue(self, source, source_port, destination, destination_port):
        source = int(ipaddress.IPv4Address(source))
        destination = int(ipaddress.IPv4Address(destination))
        if self.transform == "symmetric-or-xor":
            source, destination = source | destination, source ^ destination
            source_port, destination_port = (
                source_port | destination_port,
                source_port ^ destination_port,
            )
        return self.table[
            self.hash(source, destination, source_port, destination_port) % len(self.table)
        ]


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def unique_flows(flows):
    seen = {}
    for flow in flows:
        seen.setdefault((flow["source"], flow["source_port"], flow["destination_port"]), flow)
    return list(seen.values())


def flow_queues(rss, destination, flows, target_queue):
    """Count the distinct flows per true queue."""
    flows = unique_flows(flows)
    counts = Counter(
        rss.queue(flow["source"], flow["source_port"], destination, flow["destination_port"])
        for flow in flows
    )
    return {
        "flows": len(flows),
        "queues": {str(queue): counts[queue] for queue in sorted(counts)},
        "target_queue_fraction": round(counts[target_queue] / len(flows), 4) if flows else None,
    }


def model_checks(document):
    """Yield every screened model of a class-model result, wherever its checkpoint nests it."""
    if isinstance(document, dict):
        for key, value in document.items():
            if key == "model_checks":
                yield from value
            else:
                yield from model_checks(value)
    elif isinstance(document, list):
        for value in document:
            yield from model_checks(value)


def model_agreement(rss, destination, network, masks, destination_port):
    """Compare a class model with the true queues on random tuples from its source network.

    Agreement is the fraction of tuples on their class's most common queue. A correct model
    reaches 1.0 and a model that matches the queues by chance reaches about the largest
    queue share. Coarsening is the fraction of tuples in their queue's most common class, so a
    model that merges whole queues into fewer classes still reaches 1.0.
    """
    network = ipaddress.ip_network(network)
    rng = random.Random(1)
    table = {}
    for _ in range(MODEL_SAMPLES):
        flow = {
            "source": str(network.network_address + rng.randrange(1, network.num_addresses - 1)),
            "source_port": rng.randrange(1, 65536),
            "destination_port": destination_port,
        }
        label = syndrome(tuple_vector(flow, network), masks)
        queue = rss.queue(flow["source"], flow["source_port"], destination, destination_port)
        table.setdefault(label, Counter())[queue] += 1

    agreement = sum(max(counts.values()) for counts in table.values()) / MODEL_SAMPLES
    by_queue = {}
    for label, counts in table.items():
        for queue, count in counts.items():
            by_queue.setdefault(queue, Counter())[label] += count
    coarsening = sum(max(counts.values()) for counts in by_queue.values()) / MODEL_SAMPLES
    return {
        "agreement": round(agreement, 4),
        "coarsening": round(coarsening, 4),
        "class_queues": {
            str(label): {str(queue): counts[queue] for queue in sorted(counts)}
            for label, counts in sorted(table.items())
        },
        "class_majority_queues": {
            str(label): counts.most_common(1)[0][0] for label, counts in sorted(table.items())
        },
    }


def class_model_report(rss, destination, result, network, target_queue):
    models = []
    for check in model_checks(result):
        masks = tuple(check["masks"])
        report = {
            "status": check["status"],
            "class_bits": len(masks),
            "masks": list(masks),
            **model_agreement(rss, destination, network, masks, check["destination_port"]),
        }
        if check.get("active_class") is not None:
            classes = report["class_queues"]
            active = classes.get(str(check["active_class"]), {})
            on_target = active.get(str(target_queue), 0)
            target_total = sum(counts.get(str(target_queue), 0) for counts in classes.values())
            report["active_class"] = check["active_class"]
            report["target_queue_in_active_class"] = round(on_target / target_total, 4)
            report["active_class_on_target_queue"] = round(on_target / sum(active.values()), 4)
        models.append(report)
    return models


def transfer_report(rss, destination, trial, model, target_source, target_port):
    """Rebuild the transfer's class sets from the model and label each replayed set."""
    transfer = read(trial / "class-transfer.json")
    sources, schedules = make_schedules(
        model["source_network"],
        tuple(model["parity_masks"]),
        set(model["holdout_sources"]),
        transfer["keys_per_class"],
        1,
        transfer["oracle_settings"]["seed"],
        model["destination_port"],
    )
    recorded = {int(label): rows for label, rows in transfer["class_sets"].items()}
    if recorded != {label: [row["source"] for row in rows] for label, rows in schedules.items()}:
        raise ValueError("transfer class sets differ from the sets rebuilt from the model")

    # Transfers from before the minimal set search replayed the full class sets
    replay_keys = transfer.get("replay_keys", transfer["keys_per_class"])
    targets = []
    for record in transfer["targets"]:
        if record.get("target_class") is None:
            continue
        queue = rss.queue(target_source, record["target_port"], destination, target_port)
        replayed = schedules[record["target_class"]][:replay_keys]
        targets.append(
            {
                "target_port": record["target_port"],
                "target_queue": queue,
                "target_class": record["target_class"],
                "admitted": record.get("admitted"),
                "executed_cycles": record.get("executed_cycles"),
                "replayed_set": flow_queues(rss, destination, replayed, queue),
            }
        )
    return targets


def binomial_tail(count, threshold, probability):
    return sum(
        math.comb(count, hits) * probability**hits * (1 - probability) ** (count - hits)
        for hits in range(threshold, count + 1)
    )


def blind_report(rss, destination, sweep, target_queue, capacity):
    """Rebuild each blind random set from its seed and count its flows on the target queue.

    With a per-CPU LRU of capacity entries, a set that puts fewer flows on the target queue
    cannot evict the target on its own. The expected fraction of sets that reach the capacity
    follows from the target queue's share of the indirection table.
    """
    settings = sweep["oracle_settings"]
    share = rss.table.count(target_queue) / len(rss.table)
    groups = {}
    for trial in sweep["trials"]:
        flows = candidates(
            sweep["source_network"], trial["count"], trial["trial_seed"], settings["chaff_port"]
        )
        if identity_digest(flows) != trial["identity_sha256"]:
            raise ValueError("blind sets differ from the sets rebuilt from their seeds")
        hits = sum(
            rss.queue(flow.source, flow.source_port, destination, flow.destination_port)
            == target_queue
            for flow in flows
        )
        groups.setdefault(trial["count"], []).append((hits, trial["admitted"]))

    counts = []
    for count, group in sorted(groups.items()):
        hits = [value for value, _ in group]
        entry = {
            "identities": count,
            "trials": len(group),
            "admitted": sum(admitted for _, admitted in group),
            "target_queue_flows": {
                "mean": round(statistics.mean(hits), 2),
                "min": min(hits),
                "max": max(hits),
            },
        }
        if capacity:
            entry["trials_reaching_capacity"] = sum(value >= capacity for value in hits)
            entry["expected_reaching_capacity"] = round(binomial_tail(count, capacity, share), 4)
            entry["admitted_below_capacity"] = sum(
                admitted for value, admitted in group if value < capacity
            )
        counts.append(entry)
    return {"target_queue_share": share, "capacity": capacity, "counts": counts}


def ground_truth(trial):
    """Return the true queues of every flow set that the trial's artifacts record."""
    rss = RSS(trial / "rss.conf")
    config = read(trial / "config.json")
    destination = config["network"]["victim_experiment_ip"]
    target_source = config["limiter"]["target_source"]
    source_port = config["oracle"]["source_port"]
    target_port = config["oracle"]["destination_port"]
    target_queue = rss.queue(target_source, source_port, destination, target_port)

    report = {
        "trial": trial.name,
        "rss": {"table_entries": len(rss.table), "transform": rss.transform},
        "target": {
            "source": target_source,
            "source_port": source_port,
            "destination_port": target_port,
            "queue": target_queue,
        },
    }

    flow_sets = (
        ("working_set", "working-set.json", "learned_set"),
        ("ranked_set", "rank-result.json", "selected_set"),
        ("class_schedule", "class-model-schedule.json", "packet_sequence"),
        ("minimal_class_set", "class-minimal.json", "minimal_set"),
    )
    for name, filename, field in flow_sets:
        path = trial / filename
        if path.exists() and read(path).get(field):
            report[name] = flow_queues(rss, destination, read(path)[field], target_queue)

    result_path = trial / "class-model-result.json"
    if result_path.exists():
        result = read(result_path)
        report["class_models"] = class_model_report(
            rss, destination, result, result["source_network"], target_queue
        )

    # Older blind trials wrote the same sweep format under another name
    for name in ("blind-sweep.json", "blind-comparison.json"):
        if (trial / name).exists():
            report["blind_sets"] = blind_report(
                rss,
                destination,
                read(trial / name),
                target_queue,
                config["limiter"].get("entries_per_lru"),
            )
            break

    model_path = trial / "rss-class-model.json"
    if model_path.exists() and (trial / "class-transfer.json").exists():
        report["transfer"] = transfer_report(
            rss, destination, trial, read(model_path), target_source, target_port
        )
    return report


def share(flow_set, queue_name):
    return f"{flow_set['flows']} flows, {flow_set['target_queue_fraction']:.0%} on {queue_name}"


def summary_lines(report):
    """Return a short console summary of one ground-truth report."""
    lines = [f"ground truth: target on queue {report['target']['queue']}"]
    names = (
        ("working_set", "working set"),
        ("ranked_set", "ranked set"),
        ("class_schedule", "class schedule"),
        ("minimal_class_set", "minimal class set"),
    )
    for name, label in names:
        if name in report:
            lines.append(f"  {label}: {share(report[name], 'the target queue')}")

    models = report.get("class_models", [])
    for model in models:
        if "active_class_on_target_queue" in model:
            lines.append(
                f"  {model['status']} class model: {model['class_bits']} bits, agreement "
                f"{model['agreement']:.2f}, coarsening {model['coarsening']:.2f}, active class "
                f"holds {model['target_queue_in_active_class']:.0%} of the target queue and is "
                f"{model['active_class_on_target_queue']:.0%} on it"
            )
    rejected = [
        f"{model['agreement']:.2f}/{model['coarsening']:.2f}"
        for model in models
        if model["status"] != "validated"
    ]
    if rejected:
        lines.append(f"  rejected class models (agreement/coarsening): {', '.join(rejected)}")

    blind = report.get("blind_sets", {})
    for entry in blind.get("counts", []):
        flows = entry["target_queue_flows"]
        line = (
            f"  blind sets of {entry['identities']}: {entry['admitted']}/{entry['trials']} "
            f"admitted, {flows['mean']:g} flows on the target queue ({flows['min']} to "
            f"{flows['max']})"
        )
        if blind["capacity"]:
            line += (
                f", {entry['trials_reaching_capacity']} reached the capacity of "
                f"{blind['capacity']} (expected "
                f"{entry['expected_reaching_capacity'] * entry['trials']:.0f}), "
                f"{entry['admitted_below_capacity']} admitted below it"
            )
        lines.append(line)

    for target in report.get("transfer", []):
        lines.append(
            f"  transfer port {target['target_port']} (queue {target['target_queue']}): "
            f"{share(target['replayed_set'], 'its queue')}"
        )
    return lines


def main(argv=None):
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("trials", type=Path, nargs="+", help="no-key trial result directories")
    cli.add_argument(
        "--output", type=Path, help="write the JSON report here and print a summary instead"
    )
    args = cli.parse_args(argv)

    try:
        reports = [ground_truth(trial) for trial in args.trials]
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as error:
        cli.error(str(error))

    text = json.dumps(reports, indent=2) + "\n"
    if not args.output:
        sys.stdout.write(text)
        return 0

    args.output.write_bytes(text.encode("utf-8"))
    for report in reports:
        print(f"{report['trial']}:")
        print("\n".join(summary_lines(report)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
