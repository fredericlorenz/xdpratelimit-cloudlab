#!/usr/bin/env python3
"""Analyze randomized same-queue versus different-queue timing trials."""

import argparse
import json
import statistics
from pathlib import Path

from timing_stats import (
    auc_greater,
    fisher_exact_pvalues,
    paired_permutation_pvalue,
    percentile,
    permutation_pvalue,
    superiority,
)


RTT_SOURCES = ("user", "kernel")
SUPPORTED_SCHEMAS = (1, 2, 3, 4)


def kernel_rtts_available(document):
    return (
        document.get("schema_version") == 4
        and document.get("kernel_rx_timestamps") is True
        and document.get("mode", "rtt") == "rtt"
    )


def kernel_view(sample):
    """Return the sample with its kernel-timestamped RTTs in the RTT fields."""
    view = dict(sample)

    for phase in ("baseline", "loaded"):
        kernel = sample.get(f"{phase}_kernel_rtt_ns")
        if sample.get(f"{phase}_received") and type(kernel) is not int:
            raise ValueError(f"a received {phase} probe has no kernel timestamp")
        view[f"{phase}_rtt_ns"] = kernel

    probes = sample.get("loaded_probes")
    if isinstance(probes, list) and probes:
        converted = []
        for probe in probes:
            kernel = probe.get("kernel_rtt_ns")
            if probe.get("received") and type(kernel) is not int:
                raise ValueError("a received loaded probe has no kernel timestamp")
            converted.append({**probe, "rtt_ns": kernel})
        view["loaded_probes"] = converted
    else:
        view.pop("loaded_probes", None)

    return view


def select_rtt_source(document, rtt_source):
    if rtt_source not in RTT_SOURCES:
        raise ValueError(f"RTT source must be one of {RTT_SOURCES}")
    if rtt_source == "user":
        return document["samples"]
    if not kernel_rtts_available(document):
        raise ValueError("timing result has no kernel receive timestamps")
    return [kernel_view(sample) for sample in document["samples"]]


def measure_trial(sample):
    """Loaded probes sent and answered, the median loaded RTT and its delay over the baseline."""
    probes = sample.get("loaded_probes")
    if isinstance(probes, list) and probes:
        sent = len(probes)
        rtts = [
            probe["rtt_ns"]
            for probe in probes
            if probe.get("received") and probe.get("rtt_ns") is not None
        ]
    else:
        sent = 1
        rtts = (
            [sample["loaded_rtt_ns"]]
            if sample.get("loaded_received") and sample.get("loaded_rtt_ns") is not None
            else []
        )

    loaded = None
    delay = None
    if sample.get("baseline_received") and rtts:
        loaded = statistics.median(rtts)
        delay = loaded - sample["baseline_rtt_ns"]

    return {
        "sent": sent,
        "received": len(rtts),
        "loss": (sent - len(rtts)) / sent,
        "loaded": loaded,
        "delay": delay,
    }


def paired_summary(samples, permutations, seed):
    """Compares the same and different trial within each block of two."""
    delay_differences = []
    loss_differences = []
    valid_blocks = 0

    for offset in range(0, len(samples) - 1, 2):
        by_class = {sample["class"]: sample for sample in samples[offset : offset + 2]}
        if set(by_class) != {"same", "different"}:
            continue
        valid_blocks += 1

        same = measure_trial(by_class["same"])
        different = measure_trial(by_class["different"])
        if same["delay"] is not None and different["delay"] is not None:
            delay_differences.append(same["delay"] - different["delay"])
        loss_differences.append(same["loss"] - different["loss"])

    delay_effect = statistics.median(delay_differences) if delay_differences else None

    return {
        "blocks": len(samples) // 2,
        "valid_blocks": valid_blocks,
        "complete_latency_blocks": len(delay_differences),
        "median_latency_difference_us": delay_effect / 1000 if delay_effect is not None else None,
        "latency_superiority": superiority(delay_differences),
        "latency_permutation_pvalue_one_sided": paired_permutation_pvalue(
            delay_differences, permutations, seed
        ),
        "mean_loss_difference": statistics.mean(loss_differences) if loss_differences else None,
        "loss_superiority": superiority(loss_differences),
        "loss_permutation_pvalue_one_sided": paired_permutation_pvalue(
            loss_differences, permutations, seed + 1
        ),
    }


def microseconds(values, summarize):
    return summarize(values) / 1000 if values else None


def class_summary(samples, label):
    """Summarizes one class. Also returns its per-trial delays and loss fractions."""
    selected = [sample for sample in samples if sample["class"] == label]
    measurements = [measure_trial(sample) for sample in selected]

    complete = [measurement for measurement in measurements if measurement["delay"] is not None]
    delays = [measurement["delay"] for measurement in complete]
    loaded = [measurement["loaded"] for measurement in complete]
    sent = sum(measurement["sent"] for measurement in measurements)
    received = sum(measurement["received"] for measurement in measurements)

    burst_durations = [
        sample["burst_finished_ns"] - sample["burst_started_ns"]
        for sample in selected
        if sample.get("burst_started_ns") and sample.get("burst_finished_ns")
    ]

    summary = {
        "trials": len(selected),
        "complete_trials": len(delays),
        "baseline_loss": sum(not sample["baseline_received"] for sample in selected),
        "loaded_probes": sent,
        "loaded_responses": received,
        "loaded_loss": sent - received,
        "loaded_loss_rate": (sent - received) / sent if sent else None,
        "loaded_response_rate": received / sent if sent else None,
        "median_loaded_rtt_us": microseconds(loaded, statistics.median),
        "median_delta_us": microseconds(delays, statistics.median),
        "p95_delta_us": microseconds(delays, lambda values: percentile(values, 0.95)),
        "median_burst_duration_us": microseconds(burst_durations, statistics.median),
    }
    return summary, delays, [measurement["loss"] for measurement in measurements]


def difference(left, right):
    return left - right if left is not None and right is not None else None


def detected(effect, superiority_value, pvalue, alpha, min_auc):
    """A positive effect that is significant and consistent enough."""
    if effect is None or superiority_value is None or pvalue is None:
        return False
    return effect > 0 and superiority_value >= min_auc and pvalue <= alpha


def add_effect_decisions(report, paired, alpha, min_auc):
    if paired is not None:
        latency = (
            paired["median_latency_difference_us"],
            paired["latency_superiority"],
            paired["latency_permutation_pvalue_one_sided"],
        )
        loss = (
            paired["mean_loss_difference"],
            paired["loss_superiority"],
            paired["loss_permutation_pvalue_one_sided"],
        )
    else:
        latency = (
            report["median_effect_us"],
            report["auc_same_greater"],
            report["permutation_pvalue_one_sided"],
        )
        loss = (
            report["mean_trial_loss_difference"],
            report["auc_same_loss_greater"],
            report["trial_loss_permutation_pvalue_one_sided"],
        )

    report["latency_effect_detected"] = detected(*latency, alpha, min_auc)
    report["loss_effect_detected"] = detected(*loss, alpha, min_auc)
    report["effect_detected"] = report["latency_effect_detected"] or report["loss_effect_detected"]
    report["effect_thresholds"] = {"alpha": alpha, "min_auc": min_auc}


def median_baseline_us(samples):
    baselines = [
        sample["baseline_rtt_ns"]
        for sample in samples
        if sample.get("baseline_received") and sample.get("baseline_rtt_ns") is not None
    ]
    return microseconds(baselines, statistics.median)


def alternate_rtt_summary(document, rtt_source, permutations, seed, alpha, min_auc):
    """Compact view of the other RTT source, to compare user and kernel timing."""
    other = "user" if rtt_source == "kernel" else "kernel"
    if other == "kernel" and not kernel_rtts_available(document):
        return None

    report = analyze_source(document, permutations, seed, alpha, min_auc, other)

    return {
        "rtt_source": other,
        "median_effect_us": report["median_effect_us"],
        "auc_same_greater": report["auc_same_greater"],
        "permutation_pvalue_one_sided": report["permutation_pvalue_one_sided"],
        "latency_effect_detected": report["latency_effect_detected"],
        "same_queue_median_delta_us": report["same_queue"]["median_delta_us"],
        "different_queue_median_delta_us": report["different_queue"]["median_delta_us"],
        "median_baseline_rtt_us": report["median_baseline_rtt_us"],
    }


def analyze_source(document, permutations, seed, alpha, min_auc, rtt_source):
    """Compares the classes with the RTTs of one source."""
    supported = document.get("schema_version") in SUPPORTED_SCHEMAS
    if not supported or not isinstance(document.get("samples"), list):
        raise ValueError("unsupported timing result schema")
    if document.get("mode", "rtt") != "rtt":
        raise ValueError("only RTT timing results are supported")

    samples = select_rtt_source(document, rtt_source)
    same, same_delays, same_losses = class_summary(samples, "same")
    different, different_delays, different_losses = class_summary(samples, "different")

    effect_ns = (
        statistics.median(same_delays) - statistics.median(different_delays)
        if same_delays and different_delays
        else None
    )
    trial_loss_effect = (
        statistics.mean(same_losses) - statistics.mean(different_losses)
        if same_losses and different_losses
        else None
    )

    loss_pvalues = fisher_exact_pvalues(
        same["loaded_loss"],
        same["loaded_probes"],
        different["loaded_loss"],
        different["loaded_probes"],
    )
    response_pvalues = fisher_exact_pvalues(
        same["loaded_responses"],
        same["loaded_probes"],
        different["loaded_responses"],
        different["loaded_probes"],
    )

    paired = (
        paired_summary(samples, permutations, seed)
        if document.get("paired_trials", False)
        else None
    )

    report = {
        "mode": document.get("mode", "rtt"),
        "rtt_source": rtt_source,
        "order_seed": document.get("order_seed", 0),
        "prefill_keys": document.get("prefill_keys", 0),
        "fresh_keys": document.get("fresh_keys", False),
        "paired_trials": document.get("paired_trials", False),
        "blind_candidates": document.get("blind_candidates", False),
        "probe_queue": document["probe_queue"],
        "comparison_queue": document["comparison_queue"],
        "comparison_queues": document.get("comparison_queues", [document["comparison_queue"]]),
        "burst_packets": document["burst_packets"],
        "burst_keys": document.get("burst_keys"),
        "packets_per_key": document.get("packets_per_key"),
        "packet_size": document.get("packet_size"),
        "median_baseline_rtt_us": median_baseline_us(samples),
        "same_queue": same,
        "different_queue": different,
        "median_effect_us": effect_ns / 1000 if effect_ns is not None else None,
        "auc_same_greater": auc_greater(same_delays, different_delays),
        "permutation_pvalue_one_sided": permutation_pvalue(
            same_delays, different_delays, permutations, seed
        ),
        "loaded_loss_difference": difference(
            same["loaded_loss_rate"], different["loaded_loss_rate"]
        ),
        "loaded_loss_fisher_pvalue_one_sided": loss_pvalues[0],
        "loaded_loss_fisher_pvalue_less": loss_pvalues[1],
        "loaded_loss_fisher_pvalue_two_sided": loss_pvalues[2],
        "mean_trial_loss_difference": trial_loss_effect,
        "auc_same_loss_greater": auc_greater(same_losses, different_losses),
        "trial_loss_permutation_pvalue_one_sided": permutation_pvalue(
            same_losses, different_losses, permutations, seed, statistics.mean
        ),
        "loaded_response_difference": difference(
            same["loaded_response_rate"], different["loaded_response_rate"]
        ),
        "loaded_response_fisher_pvalue_one_sided": response_pvalues[0],
        "loaded_response_fisher_pvalue_less": response_pvalues[1],
        "loaded_response_fisher_pvalue_two_sided": response_pvalues[2],
        "permutations": permutations,
        "paired": paired,
    }

    add_effect_decisions(report, paired, alpha, min_auc)

    return report


def analyze(document, permutations=10000, seed=1, alpha=0.01, min_auc=0.65, rtt_source="user"):
    """Compares the classes with the selected RTT source and summarizes the other source."""
    report = analyze_source(document, permutations, seed, alpha, min_auc, rtt_source)
    report["alternate_rtt"] = alternate_rtt_summary(
        document, rtt_source, permutations, seed, alpha, min_auc
    )
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("result", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--permutations", type=int, default=10000)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--expect-effect", action="store_true")
    parser.add_argument("--alpha", type=float, default=0.01)
    parser.add_argument("--min-auc", type=float, default=0.65)
    parser.add_argument(
        "--rtt-source",
        choices=RTT_SOURCES,
        default="user",
        help="user: send() to recvmsg() return, kernel: send() to the kernel receive timestamp",
    )
    args = parser.parse_args()

    if args.permutations < 1:
        parser.error("permutations must be positive")

    document = json.loads(args.result.read_text(encoding="utf-8"))
    try:
        report = analyze(
            document, args.permutations, args.seed, args.alpha, args.min_auc, args.rtt_source
        )
    except ValueError as error:
        parser.error(str(error))

    encoded = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.write_text(encoded, encoding="utf-8")
    print(encoded, end="")

    if args.expect_effect and not report["effect_detected"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
