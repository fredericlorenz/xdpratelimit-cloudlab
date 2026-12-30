#!/usr/bin/env python3
"""Learn an RSS/LRU eviction set by ranking candidates from remote admission outcomes."""

import argparse
import json
import random
import sys
from dataclasses import asdict
from pathlib import Path

from no_key_attack.candidate_pool import source_pool
from no_key_attack.network_oracle import NetworkOracle, failure_message
from no_key_attack.oracle_profile import (
    add_profile_options,
    resolve_oracle_settings,
    settings_document,
)
from no_key_attack.rank_search import (
    adaptive_calibration,
    adaptive_prefix,
    prune_redundant,
    size_spec,
)


def parser():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--source-file", type=Path, required=True)
    cli.add_argument("--output", type=Path, required=True)
    cli.add_argument("--interface")
    cli.add_argument("--flush-network")
    cli.add_argument("--flush-keys", type=int)
    cli.add_argument("--train", type=int, default=600)
    cli.add_argument(
        "--training-only",
        action="store_true",
        help="save scores after training without ranked-set evaluation",
    )
    cli.add_argument("--seed", type=int, default=42)
    cli.add_argument("--calibration-sizes", default="auto")
    cli.add_argument("--calibration-repeats", type=int, default=8)
    cli.add_argument("--evaluation-sizes", default="auto")
    cli.add_argument(
        "--subset-size",
        type=int,
        default=64,
        help="group-test keys; use 0 for calibrated threshold",
    )
    cli.add_argument(
        "--no-prune",
        action="store_true",
        help="keep the evaluated prefix instead of removing redundant candidates one by one",
    )
    add_profile_options(cli)
    return cli


def validate_arguments(args):
    if args.train < 2:
        raise ValueError("training requires at least two trials")
    if args.calibration_repeats < 1:
        raise ValueError("calibration repeat count must be positive")
    if args.subset_size < 0:
        raise ValueError("subset size must not be negative")


def validate_configuration(args, pool, calibration_sizes):
    if args.subset_size >= len(pool):
        raise ValueError("invalid training trial count or subset size")
    if (
        args.subset_size == 0
        and calibration_sizes is not None
        and all(size == len(pool) for size in calibration_sizes)
    ):
        raise ValueError("automatic subset size needs a calibration size below the pool size")


def load_configuration(args):
    source = json.loads(args.source_file.read_text(encoding="utf-8"))
    pool, config = source_pool(source)
    calibration_sizes = size_spec(args.calibration_sizes, len(pool))
    evaluation_sizes = size_spec(args.evaluation_sizes, len(pool))

    target_fields = ("source", "destination", "source_port", "destination_port", "chaff_port")
    network_args = resolve_oracle_settings(
        args,
        defaults={"seed": args.seed},
        source_target={field: config[field] for field in target_fields},
    )
    return pool, calibration_sizes, evaluation_sizes, network_args


def new_result(args, pool, calibration_sizes, evaluation_sizes, network_args):
    return {
        "schema_version": 1,
        "method": "binary-oracle-group-testing",
        "source_file": str(args.source_file),
        "candidate_count": len(pool),
        "training": [],
        "calibration": {},
        "evaluations": [],
        "calibration_repeats": args.calibration_repeats,
        "calibration_strategy": "adaptive" if calibration_sizes is None else "fixed",
        "evaluation_strategy": "adaptive" if evaluation_sizes is None else "fixed",
        "random_controls": [],
        "holdout": [],
        "selected_set": [],
        "oracle_settings": settings_document(network_args),
        "status": "running",
        "error": None,
    }


class RankExperiment:
    def __init__(self, args, pool, calibration_sizes, evaluation_sizes, oracle, result):
        self.args = args
        self.pool = pool
        self.calibration_sizes = calibration_sizes
        self.evaluation_sizes = evaluation_sizes
        self.oracle = oracle
        self.result = result
        self.rng = random.Random(args.seed)

    def test(self, indices, label):
        flows = [self.pool[index] for index in indices]
        return bool(self.oracle.trial(flows, label))

    def check_empty_control(self):
        controls = [self.test([], "empty-control") for _ in range(5)]
        self.result["empty_control"] = controls

        if any(controls):
            raise RuntimeError("empty control produced target admission")

    def measure_calibration(self, size):
        outcomes = []
        for _ in range(self.args.calibration_repeats):
            chosen = self.rng.sample(range(len(self.pool)), size)
            self.rng.shuffle(chosen)
            outcomes.append(self.test(chosen, f"calibrate-{size}"))

        print(f"calibration {size}: {sum(outcomes)}/{self.args.calibration_repeats}", flush=True)
        return outcomes

    def calibrate(self):
        if self.calibration_sizes is None:
            calibration, calibrated_size, search = adaptive_calibration(
                len(self.pool), self.args.calibration_repeats, self.measure_calibration
            )
            self.result["calibration"] = calibration
            self.result["calibration_search"] = search
            return calibrated_size

        for size in self.calibration_sizes:
            self.result["calibration"][str(size)] = self.measure_calibration(size)

        return min(
            (size for size in self.calibration_sizes if size < len(self.pool)),
            key=lambda size: (
                abs(
                    sum(self.result["calibration"][str(size)]) / self.args.calibration_repeats - 0.5
                ),
                size,
            ),
        )

    def train(self, subset_size):
        positive_in = [0] * len(self.pool)
        included = [0] * len(self.pool)
        total_positive = 0

        for trial in range(self.args.train):
            chosen = self.rng.sample(range(len(self.pool)), subset_size)
            self.rng.shuffle(chosen)
            admitted = self.test(chosen, "training")
            self.result["training"].append({"indices": chosen, "admitted": admitted})
            total_positive += admitted

            for index in chosen:
                included[index] += 1
                positive_in[index] += admitted

            if (trial + 1) % 100 == 0:
                print(
                    f"training {trial + 1}/{self.args.train}: {total_positive} admissions",
                    flush=True,
                )

        if not 0 < total_positive < self.args.train:
            raise RuntimeError("training subsets did not straddle the eviction threshold")

        scores = self.score_candidates(included, positive_in, total_positive)
        self.result["scores"] = scores
        return [item["index"] for item in scores]

    def score_candidates(self, included, positive_in, total_positive):
        scores = []
        for index in range(len(self.pool)):
            if included[index] in (0, self.args.train):
                raise RuntimeError("candidate inclusion was degenerate")

            with_key = positive_in[index] / included[index]
            without_key = (total_positive - positive_in[index]) / (
                self.args.train - included[index]
            )
            scores.append(
                {
                    "index": index,
                    "effect": with_key - without_key,
                    "with_key": with_key,
                    "without_key": without_key,
                }
            )

        scores.sort(key=lambda item: (-item["effect"], item["index"]))
        return scores

    def evaluate(self, ranked, size):
        chosen = sorted(ranked[:size])
        outcomes = [self.test(chosen, f"ranked-{size}") for _ in range(12)]
        row = {"size": size, "admissions": outcomes, "indices": chosen}
        self.result["evaluations"].append(row)
        print(f"ranked {size}: {sum(outcomes)}/12", flush=True)

        if sum(outcomes) < 10:
            return False

        cycles = self.oracle.cycle(
            [self.pool[index] for index in chosen], 50, f"steady-state-{size}"
        )
        row["steady_state_admissions"] = cycles
        print(f"steady-state {size}: {sum(cycles)}/50", flush=True)
        return len(cycles) == 50 and all(cycles)

    def select_ranked(self, ranked, subset_size):
        if self.evaluation_sizes is None:
            chosen_size, search = adaptive_prefix(
                max(1, subset_size // 4), len(self.pool), lambda size: self.evaluate(ranked, size)
            )
            self.result["evaluation_search"] = search
        else:
            chosen_size = None
            for size in self.evaluation_sizes:
                if self.evaluate(ranked, size):
                    chosen_size = size
                    break

        if chosen_size is None:
            raise RuntimeError("no ranked subset passed isolated and steady-state checks")

        self.result["evaluated_prefix_size"] = chosen_size
        return sorted(ranked[:chosen_size])

    def prune(self, selected):
        def measure(candidate):
            return [self.test(candidate, f"prune-{len(candidate)}") for _ in range(12)]

        def validate(candidate):
            return self.oracle.cycle(
                [self.pool[index] for index in candidate], 50, f"prune-steady-{len(candidate)}"
            )

        return prune_redundant(selected, measure, validate)

    def compare_controls(self, selected):
        for control in range(10):
            sample = sorted(self.rng.sample(range(len(self.pool)), len(selected)))
            outcomes = [self.test(sample, "random-control") for _ in range(5)]
            self.result["random_controls"].append(
                {
                    "indices": sample,
                    "admissions": outcomes,
                }
            )
            print(f"random control {control + 1}/10: {sum(outcomes)}/5", flush=True)

        self.result["holdout"] = [self.test(selected, "ranked-holdout") for _ in range(30)]
        print(f"holdout {sum(self.result['holdout'])}/30", flush=True)

    def run(self):
        self.check_empty_control()
        calibrated_size = self.calibrate()

        subset_size = self.args.subset_size or calibrated_size
        self.result["training_subset_size"] = subset_size
        ranked = self.train(subset_size)

        if self.args.training_only:
            self.result["status"] = "training_complete"
            return

        selected = self.select_ranked(ranked, subset_size)
        pruning = None
        if not self.args.no_prune:
            selected, pruning = self.prune(selected)

        self.result["pruning"] = pruning
        self.result["selected_size"] = len(selected)
        self.result["selected_set"] = [asdict(self.pool[index]) for index in selected]
        self.result["selected_indices"] = selected

        self.compare_controls(selected)
        self.result["status"] = "complete"


def write_result(path, result):
    with path.open("x", encoding="utf-8") as target:
        json.dump(result, target, indent=2)
        target.write("\n")


def main(argv=None):
    cli = parser()
    args = cli.parse_args(argv)

    try:
        validate_arguments(args)
        pool, calibration_sizes, evaluation_sizes, network_args = load_configuration(args)
        validate_configuration(args, pool, calibration_sizes)
    except (OSError, ValueError, KeyError) as error:
        cli.error(str(error))

    result = new_result(args, pool, calibration_sizes, evaluation_sizes, network_args)
    oracle = None

    try:
        oracle = NetworkOracle(network_args)
        experiment = RankExperiment(args, pool, calibration_sizes, evaluation_sizes, oracle, result)
        experiment.run()
    except Exception as error:
        result["status"] = "failed"
        result["error"] = failure_message(error)
        print(f"group testing failed: {result['error']}", file=sys.stderr, flush=True)
    finally:
        if oracle is not None:
            result["packets_sent"] = oracle.sent_packets
            result["oracle_trials"] = len(oracle.trials)
            result["flush_sources_used"] = oracle.flush_sources
            oracle.close()

        write_result(args.output, result)

    return 0 if result["status"] in ("complete", "training_complete") else 1


if __name__ == "__main__":
    raise SystemExit(main())
