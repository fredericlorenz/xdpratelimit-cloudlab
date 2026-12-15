#!/usr/bin/env python3
"""Verify packet accounting and RSS placement for a timing-oracle trial."""

import argparse
import json
from collections import Counter
from pathlib import Path

from verify_attack import packet_counts

# The sender marks a blind run, which has no preselected comparison queue, with UINT32_MAX
NO_COMPARISON_QUEUE = 0xFFFFFFFF
# trafficgen marks a tuple without an RSS prediction with the same value
UNKNOWN_QUEUE = 0xFFFFFFFF
# Without XDP the NIC also counts frames such as ARP or IPv6 neighbour discovery
NIC_UNRELATED_FRAME_LIMIT = 64


def observed_queue_counts(evidence):
    queue_entries = evidence["maps"]["rl_queue_stats"]["entries"]
    global_entries = evidence["maps"]["rl_stats"]["entries"]
    queue_cpu_counts = packet_counts(queue_entries)
    global_counts = packet_counts(global_entries)
    actual_queues = {}
    queue_cpus = {}

    for (queue, cpu), count in queue_cpu_counts.items():
        if not count:
            continue
        actual_queues[queue] = actual_queues.get(queue, 0) + count
        queue_cpus.setdefault(queue, []).append(cpu)

    return queue_cpu_counts, global_counts, actual_queues, queue_cpus


def nic_queue_counts(before, after, require):
    """Packets each receive queue counted between two victim snapshots."""
    first = before.get("rx_queue_packets")
    last = after.get("rx_queue_packets")
    valid = (
        isinstance(first, dict)
        and isinstance(last, dict)
        and bool(last)
        and set(first) == set(last)
        and before.get("interface") == after.get("interface")
        and all(queue.isdigit() and last[queue] >= first[queue] for queue in last)
    )
    require(valid, "invalid victim NIC queue counters")
    if not valid:
        return {}
    return {int(queue): last[queue] - first[queue] for queue in last if last[queue] > first[queue]}


def background_queue_packets(background, require):
    """Packets the background sender sent, by predicted queue."""
    flows = background.get("flows")
    packets_per_flow = background.get("packets_per_flow")
    queues = background.get("predicted_queues")
    valid = (
        type(flows) is int
        and type(packets_per_flow) is int
        and isinstance(queues, list)
        and len(queues) == flows
        and all(type(queue) is int and queue != UNKNOWN_QUEUE for queue in queues)
        and background.get("sent") == background.get("intended") == flows * packets_per_flow
    )
    require(valid, "invalid background load accounting")
    if not valid:
        return {}
    return {queue: count * packets_per_flow for queue, count in Counter(queues).items()}


def expected_queue_counts(summary, samples, require):
    trials = summary["trials"]
    probe_queue = summary["probe_queue"]

    # Older summaries lack these fields and used fixed warmup and probe counts
    comparison_queues = summary.get("comparison_queues", [summary["comparison_queue"]])
    warmup_packets = summary.get("warmup_packets", 5)
    probes_per_trial = summary.get("probe_packets_per_trial", 2)
    blind_candidates = summary.get("blind_candidates", False)
    expected = {probe_queue: warmup_packets + probes_per_trial * trials}

    for queue in comparison_queues:
        expected[queue] = 0

    seen_trials = set()
    same_count = 0
    different_count = 0
    for sample in samples:
        trial = sample.get("trial")
        label = sample.get("class")
        burst_queue = sample.get("burst_queue")
        require(
            type(trial) is int and 0 <= trial < trials and trial not in seen_trials,
            "invalid or duplicate timing sample index",
        )
        seen_trials.add(trial)

        if label == "same":
            same_count += 1
            require(
                burst_queue == probe_queue,
                "same-queue sample has an incorrect predicted queue",
            )
            expected[probe_queue] += summary["burst_packets"]
        elif label == "different":
            different_count += 1
            if blind_candidates:
                require(
                    type(burst_queue) is int and burst_queue != probe_queue,
                    "blind different-queue sample has an incorrect predicted queue",
                )
                expected.setdefault(burst_queue, 0)
            else:
                require(
                    burst_queue in comparison_queues,
                    "different-queue sample has an incorrect predicted queue",
                )
            if burst_queue in expected:
                expected[burst_queue] += summary["burst_packets"]
        else:
            require(False, "invalid timing sample class")

    if not blind_candidates:
        require(abs(same_count - different_count) <= 1, "timing classes are not balanced")
    if summary.get("paired_trials"):
        require(
            trials % 2 == 0
            and all(
                {samples[index].get("class"), samples[index + 1].get("class")}
                == {"same", "different"}
                for index in range(0, trials, 2)
            ),
            "paired timing blocks must contain one sample from each class",
        )

    if any("candidate_index" in sample for sample in samples):
        # Each pass measures the whole fresh-key pool once
        passes = summary.get("passes", 1)
        require(
            type(passes) is int and passes >= 1 and trials % passes == 0,
            "invalid timing pass count",
        )
        pool = trials // max(passes, 1) if type(passes) is int else trials
        indexes = [sample.get("candidate_index") for sample in samples]
        counts = Counter(indexes)
        require(
            all(type(index) is int and 0 <= index < pool for index in indexes)
            and (
                not summary.get("fresh_keys")
                or (len(counts) == pool and all(count == passes for count in counts.values()))
            ),
            "timing candidate order is not a permutation of the candidate pool",
        )

    for queue, packets in prefill_queue_packets(summary, require).items():
        expected[queue] = expected.get(queue, 0) + packets
    return expected


def prefill_queue_packets(summary, require):
    """Packets the sender used to fill the limiter map, by predicted queue."""
    # Summaries from before the map prefill have none of these fields
    keys = summary.get("prefill_keys", 0)
    sent = summary.get("prefill_packets_sent", 0)
    by_queue = summary.get("prefill_queue_packets", {})
    valid = (
        type(keys) is int
        and type(sent) is int
        and isinstance(by_queue, dict)
        and all(
            isinstance(queue, str) and queue.isdigit() and type(packets) is int and packets > 0
            for queue, packets in by_queue.items()
        )
    )
    require(valid, "invalid timing map prefill accounting")
    if not valid:
        return {}

    require(keys == sent == sum(by_queue.values()), "timing map prefill was not sent completely")
    if keys:
        require(
            summary.get("blind_candidates", False), "timing map prefill requires blind candidates"
        )
    return {int(queue): packets for queue, packets in by_queue.items()}


def evaluate(summary, evidence=None, background=None, nic=None):
    """Check the victim's packet counts against the timing sender.

    The counts come from the limiter's evidence or, for a run without XDP, from the NIC
    snapshots in nic (before, after). Background load adds its own packets to each queue.
    """
    failures = []

    def require(condition, message):
        if not condition:
            failures.append(message)

    require(summary.get("schema_version") in (1, 2, 3, 4), "unsupported timing summary schema")
    require(summary.get("mode", "rtt") == "rtt", "only RTT timing is supported")
    if nic is None:
        require(evidence.get("schema_version") == 2, "unsupported evidence schema")
    samples = summary.get("samples")
    require(isinstance(samples, list), "timing samples are missing")
    if not isinstance(samples, list):
        return {"valid": False, "failures": failures}

    trials = summary.get("trials")
    burst_packets = summary.get("burst_packets")
    probe_queue = summary.get("probe_queue")
    comparison_queue = summary.get("comparison_queue")

    # Older summaries lack these fields and used fixed warmup and probe counts
    comparison_queues = summary.get("comparison_queues", [comparison_queue])
    blind_candidates = summary.get("blind_candidates", False)
    warmup_packets = summary.get("warmup_packets", 5)
    probe_packets_per_trial = summary.get("probe_packets_per_trial", 2)
    require(type(trials) is int and trials >= 2, "invalid timing trial count")
    require(type(burst_packets) is int and burst_packets >= 2, "invalid timing burst packet count")
    require(
        type(probe_queue) is int
        and type(comparison_queue) is int
        and isinstance(comparison_queues, list),
        "invalid timing queue set",
    )

    if blind_candidates:
        require(
            comparison_queue == NO_COMPARISON_QUEUE and not comparison_queues,
            "blind timing must not preselect comparison queues",
        )
        require(
            all(
                isinstance(sample.get("candidate_source"), str)
                and type(sample.get("candidate_source_port")) is int
                and 1 <= sample["candidate_source_port"] <= 65535
                and type(sample.get("candidate_destination_port")) is int
                and 1 <= sample["candidate_destination_port"] <= 65535
                for sample in samples
            ),
            "blind timing candidate metadata is invalid",
        )
    else:
        require(
            comparison_queues
            and all(type(queue) is int for queue in comparison_queues)
            and len(set(comparison_queues)) == len(comparison_queues)
            and probe_queue not in comparison_queues
            and comparison_queue == comparison_queues[0],
            "invalid timing queue set",
        )

    require(len(samples) == trials, "timing sample count differs from trial count")
    require(
        type(warmup_packets) is int and warmup_packets >= 1, "invalid timing warmup packet count"
    )
    require(
        type(probe_packets_per_trial) is int and probe_packets_per_trial >= 2,
        "invalid probe packet count per timing trial",
    )

    expected_queues = {}
    background_packets = 0
    if not failures:
        expected_queues = expected_queue_counts(summary, samples, require)
        if background is not None:
            for queue, packets in background_queue_packets(background, require).items():
                expected_queues[queue] = expected_queues.get(queue, 0) + packets
                background_packets += packets

    if nic is None:
        queue_cpu_counts, global_counts, actual_queues, queue_cpus = observed_queue_counts(evidence)
    else:
        queue_cpu_counts, queue_cpus = {}, {}
        actual_queues = nic_queue_counts(*nic, require)

    expected_total = sum(expected_queues.values()) if expected_queues else None
    actual_total = sum(actual_queues.values())
    missing_total = expected_total - actual_total if expected_total is not None else 0
    ingress_loss_rate = missing_total / expected_total if expected_total else None
    missing_by_queue = {
        queue: expected - actual_queues.get(queue, 0) for queue, expected in expected_queues.items()
    }

    if nic is None:
        require(
            expected_total is not None and actual_total == expected_total,
            "victim packet count differs from the timing sender",
        )
        require(
            sum(global_counts.values()) == actual_total,
            "global and queue packet counters disagree",
        )
        unexpected_queues = set(actual_queues) - set(expected_queues)
        excess_packets = any(missing < 0 for missing in missing_by_queue.values())
        require(
            not unexpected_queues and not excess_packets,
            "observed packets reached a queue not predicted by the timing labels",
        )
        require(
            all(len(cpus) == 1 for cpus in queue_cpus.values()),
            "a timing queue executed on more than one CPU",
        )
    else:
        # A packet on the wrong queue leaves its predicted queue short
        require(
            expected_total is not None
            and all(missing <= 0 for missing in missing_by_queue.values()),
            "a predicted queue received fewer packets than the timing sender sent",
        )
        require(
            -missing_total <= NIC_UNRELATED_FRAME_LIMIT,
            "the victim NIC received more frames than the timing traffic explains",
        )

    return {
        "valid": not failures,
        "failures": failures,
        "packet_counters": "xdp" if nic is None else "nic",
        "background_packets": background_packets,
        "expected_ipv4_packets": expected_total,
        "observed_ipv4_packets": actual_total,
        "sender_to_xdp_loss_packets": missing_total,
        "sender_to_xdp_loss_rate": ingress_loss_rate,
        "missing_packets_by_queue": [
            {"queue": queue, "packets": count} for queue, count in sorted(missing_by_queue.items())
        ],
        "expected_packets_by_queue": [
            {"queue": queue, "packets": count} for queue, count in sorted(expected_queues.items())
        ],
        "observed_packets_by_queue_cpu": [
            {"queue": queue, "cpu": cpu, "packets": count}
            for (queue, cpu), count in sorted(queue_cpu_counts.items())
            if count
        ],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--summary", required=True, type=Path)
    counters = parser.add_mutually_exclusive_group(required=True)
    counters.add_argument("--evidence", type=Path, help="limiter evidence")
    counters.add_argument(
        "--nic-before", type=Path, help="victim snapshot before a run without XDP"
    )
    parser.add_argument("--nic-after", type=Path, help="victim snapshot after a run without XDP")
    parser.add_argument("--background", type=Path, help="background load summary")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if (args.nic_before is None) != (args.nic_after is None):
        parser.error("--nic-before and --nic-after go together")

    def load(path):
        return None if path is None else json.loads(path.read_text(encoding="utf-8"))

    try:
        nic = None
        if args.nic_before is not None:
            nic = (load(args.nic_before), load(args.nic_after))
        report = evaluate(load(args.summary), load(args.evidence), load(args.background), nic)
    except (OSError, ValueError, KeyError, TypeError, IndexError) as error:
        report = {"valid": False, "failures": [str(error)]}

    encoded = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.write_text(encoded, encoding="utf-8")
    print(encoded, end="")
    return 0 if report["valid"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
