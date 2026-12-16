#!/usr/bin/env python3
"""Rank an unseen candidate pool using only repeated RTT observations.

With --wan-trace, noise measured on a WAN path is added to every observation, so a LAN measurement
is ranked as if it had crossed that path.
"""

import argparse
import json
import random
import statistics
from dataclasses import dataclass, replace
from pathlib import Path

from timing_candidates import RTT_SOURCES, load_pool
from timing_stats import auc_greater
from wan_noise import WAN_BASELINES, WanNoise, add_wan_noise, load_wan_traces

AGGREGATES = ("median", "mean", "trimmed")
DIRECTIONS = ("slower", "faster", "auto")


@dataclass(frozen=True)
class RankingSettings:
    minimum_repeats: int  # Observations per candidate, counting runs and passes
    rtt_source: str = "user"
    method: str = "median"  # How a candidate's observations are combined
    direction: str = "slower"
    queue_count: int | None = None  # Needed by auto and by the training threshold
    noise: WanNoise | None = None  # Measured WAN noise added to every observation


def combine(values, method):
    if not values:
        raise ValueError("a candidate has no observations")

    if method == "median":
        return statistics.median(values)
    if method == "mean":
        return statistics.fmean(values)
    if method == "trimmed":
        ordered = sorted(values)
        cut = int(len(ordered) * 0.2)
        return statistics.fmean(ordered[cut : len(ordered) - cut] or ordered)

    raise ValueError(f"aggregate must be one of {AGGREGATES}")


def robust_sd(values):
    if len(values) < 2:
        return 0.0

    middle = statistics.median(values)
    return 1.4826 * statistics.median(abs(value - middle) for value in values)


def separation(observations, scores, method):
    """How far candidate scores spread compared with their own measurement noise.

    About 1 means the scores differ no more than repeat noise explains. A clear queue effect gives
    values well above 1.
    """
    noise = statistics.median(robust_sd(values) for values in observations)
    count = statistics.median(len(values) for values in observations)
    standard_error = noise / count**0.5 * (1.2533 if method == "median" else 1.0)

    spread = statistics.pstdev(scores)
    return spread / standard_error if standard_error > 0 else None


def resolve_direction(scores, direction, queue_count):
    """Ranking sign: +1 ranks slower candidates first, -1 faster ones."""
    if direction == "slower":
        return 1, None
    if direction == "faster":
        return -1, None
    if not queue_count or queue_count < 2:
        raise ValueError("direction auto needs the queue count")

    ordered = sorted(scores)
    minority = max(1, round(len(ordered) / queue_count))
    middle = statistics.median(ordered)
    above = statistics.fmean(ordered[-minority:]) - middle
    below = middle - statistics.fmean(ordered[:minority])

    sign = 1 if above >= below else -1
    return sign, {
        "minority_size": minority,
        "slower_side_us": above / 1000,
        "faster_side_us": below / 1000,
        "chosen": "slower" if sign > 0 else "faster",
    }


def aggregate(paths, settings):
    """Ranks the candidates of one pool. Also returns the probe queue, the runs and the sign."""
    if settings.method not in AGGREGATES:
        raise ValueError(f"aggregate must be one of {AGGREGATES}")
    if settings.direction not in DIRECTIONS:
        raise ValueError(f"direction must be one of {DIRECTIONS}")
    runs = load_pool(paths, settings.rtt_source)
    noise_report = None
    if settings.noise:
        runs, noise_report = add_wan_noise(runs, settings.noise)

    queue, first = runs[0]

    combined = []
    for key in first:
        observations = [delta for _, rows in runs for _, delta in rows[key]["observations"]]
        if len(observations) < settings.minimum_repeats:
            raise ValueError(
                f"at least {settings.minimum_repeats} observations per candidate are required"
            )
        combined.append(
            {"candidate": key, "observations": observations, "same_queue": first[key]["same_queue"]}
        )

    scores = [combine(row["observations"], settings.method) for row in combined]
    sign, auto = resolve_direction(scores, settings.direction, settings.queue_count)

    ranked = [
        {
            "candidate": row["candidate"],
            "delta_ns": score,
            "score_ns": sign * score,
            "same_queue": row["same_queue"],
        }
        for row, score in zip(combined, scores)
    ]
    ranked.sort(key=lambda row: (-row["score_ns"], row["candidate"]))

    details = {
        "aggregate": settings.method,
        "direction": "slower" if sign > 0 else "faster",
        "direction_requested": settings.direction,
        "observations_per_candidate": len(combined[0]["observations"]),
        "separation_index": separation(
            [row["observations"] for row in combined], scores, settings.method
        ),
    }
    if auto:
        details["auto_direction"] = auto
    if noise_report:
        details["simulated_wan_noise"] = noise_report

    return queue, ranked, runs, sign, details


def stability(runs, count, sign, method):
    """Mean Jaccard overlap of the top count candidates between every two runs."""
    rankings = []
    for _, rows in runs:
        scored = {
            key: sign * combine([delta for _, delta in row["observations"]], method)
            for key, row in rows.items()
        }
        ordered = sorted(scored.items(), key=lambda item: (-item[1], item[0]))
        rankings.append({key for key, _ in ordered[:count]})
    if len(rankings) < 2:
        return None

    overlaps = []
    for left in range(len(rankings)):
        for right in range(left + 1, len(rankings)):
            union = rankings[left] | rankings[right]
            overlaps.append(len(rankings[left] & rankings[right]) / len(union))
    return statistics.mean(overlaps)


def auc_same_first(ranked):
    """Share of (same, different) pairs that the ranking orders correctly."""
    same = [row["score_ns"] for row in ranked if row["same_queue"]]
    different = [row["score_ns"] for row in ranked if row["same_queue"] is False]
    return auc_greater(same, different)


def selected_rows(rows, method):
    return [
        {
            "source": row["candidate"][0],
            "source_port": row["candidate"][1],
            "destination_port": row["candidate"][2],
            f"{method}_delta_us": row["delta_ns"] / 1000,
        }
        for row in rows
    ]


def schedule_for(rows, packets_per_key, name):
    sequence = []
    for row in rows:
        flow = {
            "source": row["candidate"][0],
            "source_port": row["candidate"][1],
            "destination_port": row["candidate"][2],
        }
        sequence.extend([flow] * packets_per_key)
    return {"schema_version": 1, "name": name, "packet_sequence": sequence}


def analyze(
    training_paths, holdout_paths, selected_count, packets_per_key, settings, random_seed=None
):
    """Selects holdout candidates above a threshold learned on a disjoint training pool."""
    if not training_paths:
        return analyze_unlabeled(
            holdout_paths, selected_count, packets_per_key, settings, random_seed
        )
    if random_seed is not None:
        raise ValueError("a random selection ranks a single pool without training runs")

    training_queue, training, training_runs, sign, training_details = aggregate(
        training_paths, settings
    )

    # The holdout pool is ranked in the direction chosen on the training pool, with its own noise
    direction = "slower" if sign > 0 else "faster"
    noise = replace(settings.noise, seed=settings.noise.seed + 1) if settings.noise else None
    holdout_settings = replace(settings, direction=direction, noise=noise)
    holdout_queue, holdout, holdout_runs, _, holdout_details = aggregate(
        holdout_paths, holdout_settings
    )
    if training_queue != holdout_queue:
        raise ValueError("training and holdout runs use different probe queues")

    training_keys = {row["candidate"] for row in training}
    holdout_keys = {row["candidate"] for row in holdout}
    if training_keys & holdout_keys:
        raise ValueError("training and holdout candidate pools overlap")
    training_sources = {candidate[0] for candidate in training_keys}
    holdout_sources = {candidate[0] for candidate in holdout_keys}
    if training_sources & holdout_sources:
        raise ValueError("training and holdout source identities overlap")
    if not 1 <= selected_count < len(holdout):
        raise ValueError("selected count must be smaller than the holdout pool")

    expected_training = max(1, round(len(training) / settings.queue_count))
    threshold_ns = training[expected_training - 1]["score_ns"]
    classified = [row for row in holdout if row["score_ns"] >= threshold_ns]
    if len(classified) < selected_count:
        raise ValueError("fewer holdout candidates exceed the training-derived RTT threshold")

    selected = classified[:selected_count]
    next_score = holdout[selected_count]["score_ns"]
    selected_same = sum(row["same_queue"] for row in selected)

    report = {
        "schema_version": 2,
        "method": "blind-rtt-candidate-ranking",
        "status": "complete",
        "attacker_visible": {
            "rtt_source": settings.rtt_source,
            "queue_count": settings.queue_count,
            "training_candidates": len(training),
            "holdout_candidates": len(holdout),
            "repeats_per_pool": len(training_paths),
            "ranking": training_details,
            "holdout_ranking": holdout_details,
            "training_quantile_threshold_us": sign * threshold_ns / 1000,
            "holdout_candidates_above_threshold": len(classified),
            "selected_count": selected_count,
            "selection_margin_us": (selected[-1]["score_ns"] - next_score) / 1000,
            "training_top_set_jaccard": stability(
                training_runs, expected_training, sign, settings.method
            ),
            "holdout_top_set_jaccard": stability(
                holdout_runs, selected_count, sign, settings.method
            ),
            "selected": selected_rows(selected, settings.method),
        },
        "evaluator_only": {
            "probe_queue": training_queue,
            "training_top_same_queue": sum(
                row["same_queue"] for row in training[:expected_training]
            ),
            "training_top_count": expected_training,
            "holdout_selected_same_queue": selected_same,
            "holdout_selected_count": selected_count,
            "holdout_selected_precision": selected_same / selected_count,
            "holdout_auc_same_ranked_first": auc_same_first(holdout),
        },
    }
    return report, schedule_for(selected, packets_per_key, "blind-rtt-ranked-holdout")


def analyze_unlabeled(paths, selected_count, packets_per_key, settings, random_seed=None):
    """Selects the top candidates of a single pool or a random control set with random_seed."""
    _, ranked, runs, sign, details = aggregate(paths, settings)
    if not 1 <= selected_count < len(ranked):
        raise ValueError("selected count must be smaller than the candidate pool")

    if random_seed is None:
        selected = ranked[:selected_count]
    else:
        # The control draws as many candidates from the same pool without using their RTTs
        selected = random.Random(random_seed).sample(ranked, selected_count)
    report = {
        "schema_version": 2,
        "method": "blind-rtt-candidate-ranking",
        "status": "complete",
        "attacker_visible": {
            "rtt_source": settings.rtt_source,
            "candidates": len(ranked),
            "repeats": len(paths),
            "ranking": details,
            "selection": "ranked" if random_seed is None else "random",
            "random_seed": random_seed,
            "selected_count": selected_count,
            "top_set_jaccard": stability(runs, selected_count, sign, settings.method),
            "selected": selected_rows(selected, settings.method),
        },
    }

    # Queue labels exist only when the run had the victim's RSS configuration
    if all(row["same_queue"] is not None for row in ranked):
        same_total = sum(row["same_queue"] for row in ranked)
        selected_same = sum(row["same_queue"] for row in selected)
        top_same = sum(row["same_queue"] for row in ranked[:same_total])
        report["evaluator_only"] = {
            "selected_same_queue": selected_same,
            "selected_count": selected_count,
            "selected_precision": selected_same / selected_count,
            "same_queue_candidates": same_total,
            "top_same_queue_count_precision": top_same / same_total if same_total else None,
            "auc_same_ranked_first": auc_same_first(ranked),
        }

    name = "blind-rtt-ranked-pool" if random_seed is None else "blind-rtt-random-pool"
    return report, schedule_for(selected, packets_per_key, name)


def parser():
    cli = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    cli.add_argument("--training", type=Path, action="append")
    cli.add_argument("--holdout", type=Path, action="append", required=True)
    cli.add_argument("--queue-count", type=int)
    cli.add_argument("--selected-count", type=int, default=32)
    cli.add_argument(
        "--minimum-repeats",
        type=int,
        default=5,
        help="minimum observations per candidate (runs x passes)",
    )
    cli.add_argument("--packets-per-key", type=int, default=2)
    cli.add_argument(
        "--random-seed",
        type=int,
        help="select a seeded random control set from the pool instead of the top candidates",
    )
    cli.add_argument("--rtt-source", choices=RTT_SOURCES, default="user")
    cli.add_argument("--aggregate", choices=AGGREGATES, default="median")
    cli.add_argument(
        "--direction",
        choices=DIRECTIONS,
        default="slower",
        help="auto picks the side the queue-sharing minority lies on",
    )
    trace_help = "wan_burst_client trace whose noise is added to every observation (repeatable)"
    cli.add_argument("--wan-trace", type=Path, action="append", help=trace_help)
    cli.add_argument("--wan-baseline", choices=WAN_BASELINES, default="waited")
    cli.add_argument("--wan-seed", type=int, default=0)
    cli.add_argument("--wan-noise-scale", type=float, default=1.0)
    cli.add_argument("--output", type=Path, required=True)
    cli.add_argument("--schedule-output", type=Path, required=True)
    return cli


def wan_noise(args):
    if not args.wan_trace:
        return None

    traces = load_wan_traces(args.wan_trace, args.wan_baseline)
    return WanNoise(traces, args.wan_baseline, args.wan_seed, args.wan_noise_scale)


def main(argv=None):
    cli = parser()
    args = cli.parse_args(argv)

    needs_queues = bool(args.training) or args.direction == "auto"
    queues_valid = args.queue_count is not None and args.queue_count >= 2
    if args.minimum_repeats < 2 or args.packets_per_key < 1 or (needs_queues and not queues_valid):
        cli.error("queue count, repeats or packets per key are invalid")
    if args.output.exists() or args.schedule_output.exists():
        cli.error("output path already exists")

    settings = RankingSettings(
        args.minimum_repeats, args.rtt_source, args.aggregate, args.direction, args.queue_count
    )
    try:
        settings = replace(settings, noise=wan_noise(args))
        report, schedule = analyze(
            args.training or [],
            args.holdout,
            args.selected_count,
            args.packets_per_key,
            settings,
            args.random_seed,
        )
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as error:
        cli.error(str(error))

    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    args.schedule_output.write_text(json.dumps(schedule, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
