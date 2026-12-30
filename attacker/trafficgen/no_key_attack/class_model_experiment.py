"""Run the stateful RSS class-model learning experiment."""

import json
import math
import random

from no_key_attack.candidate_ranking import rank_prefix
from no_key_attack.model_learning import (
    BATCH_FRACTIONS,
    FIT_FRACTIONS,
    calibrate_group_size,
    confirmed_batch,
    extend_training,
    fit_candidates,
    fit_sizes,
    largest_class,
    mask_signature,
    observed_call,
    save_checkpoint,
    validate_model,
)
from no_key_attack.oracle_profile import settings_document


def new_result(args, inputs):
    return {
        "schema_version": 1,
        "method": "admission-oracle-adaptive-rss-classes",
        "source_file": str(args.source_file),
        "source_network": str(inputs["network"]),
        "oracle_profile": str(args.oracle_profile),
        "profile_packets": inputs["profile"]["total_packets_sent"],
        "candidate_count": len(inputs["pool"]),
        "oracle_settings": settings_document(inputs["settings"]),
        "parameters": {
            "first_checkpoints": inputs["first_points"],
            "second_checkpoints": inputs["second_points"],
            "batch_fractions": BATCH_FRACTIONS,
            "batch_sizes": inputs["batch_sizes"],
            "fit_fractions": FIT_FRACTIONS,
            "fit_attempts": args.fit_attempts,
            "class_bits": args.class_bits,
            "min_support_fraction": args.min_support_fraction,
            "confirm_blocks": args.confirm_blocks,
            "replay_cycles": args.replay_cycles,
            "max_online_packets": args.max_online_packets,
            "early_abandon_checkpoint": args.early_abandon_checkpoint,
            "min_excluded_observations": args.min_excluded_observations,
            "stability_window": args.stability_window,
            "min_rank_stability": args.min_rank_stability,
        },
        "calibration": [],
        "first_training": [],
        "first_checkpoints": [],
        "status": "running",
        "error": None,
    }


class ModelExperiment:
    def __init__(self, args, inputs, result, oracle):
        self.args = args
        self.inputs = inputs
        self.result = result
        self.oracle = oracle
        self.pool = inputs["pool"]
        self.rng = random.Random(args.seed)
        self.excluded = {flow.source for flow in self.pool}
        self.attempted_masks = {}

    def save(self):
        self.result["packets_sent"] = self.oracle.sent_packets
        save_checkpoint(self.args.output, self.result)

    def stable_ranking(self, first_count, ranking, row):
        prior_count = first_count - self.args.stability_window
        if prior_count < 2:
            return True

        prior = rank_prefix(self.result["first_training"], len(self.pool), prior_count)
        size = self.inputs["batch_sizes"][0]
        current_indices = {index for index, _ in ranking[:size]}
        prior_indices = {index for index, _ in prior[:size]}
        overlap = len(current_indices & prior_indices)
        row["rank_overlap"] = overlap
        row["rank_stability"] = round(overlap / size, 4)
        stable = overlap >= math.ceil(self.args.min_rank_stability * size)
        if not stable:
            row["skipped_reason"] = "ranking_unstable"
            print(
                f"skip first {first_count}: top-{size} overlap {overlap}/{size}",
                flush=True,
            )
        return stable

    def write_validated_model(self, candidate, evidence, sequence):
        settings = self.inputs["settings"]
        model = {
            "schema_version": 1,
            "model_type": "admission_consensus_affine_queue_quotient",
            "validation_status": "admission_oracle_validated",
            "rss_key_recovered": False,
            "source_network": str(self.inputs["network"]),
            "destination": settings.destination,
            "destination_port": evidence["destination_port"],
            "class_bits": len(candidate["masks"]),
            "parity_masks": candidate["masks"],
            "training_tuple_count": candidate["selected_keys"],
            "consensus_count": candidate["support"],
            "class_labels_are_numeric_queues": False,
            "active_class": evidence["active_class"],
            "holdout_sources": evidence["holdout_sources"],
            "source_result": str(self.args.output),
        }
        self.args.model_output.write_text(json.dumps(model, indent=2) + "\n", encoding="utf-8")
        schedule = {
            "schema_version": 1,
            "name": f"adaptive-class-{evidence['active_class']}",
            "packet_sequence": sequence,
        }
        self.args.schedule_output.write_text(
            json.dumps(schedule, indent=2) + "\n", encoding="utf-8"
        )

    def validate_candidates(self, batch, training, checkpoint, first_count, second_count):
        fitted, eligible = fit_candidates(
            batch,
            training,
            self.inputs["network"],
            fit_sizes(len(batch), self.args.class_bits),
            self.args.fit_attempts,
            self.args.min_support_fraction,
            self.args.seed,
            first_count,
            second_count,
            self.args.class_bits,
        )
        checkpoint["fits"] = fitted

        candidates = [
            candidate
            for candidate in eligible
            if self.attempted_masks.get(mask_signature(candidate["masks"]), 0) < 2
        ]

        for candidate in candidates[: self.args.max_models_per_checkpoint]:
            signature = mask_signature(candidate["masks"])
            self.attempted_masks[signature] = self.attempted_masks.get(signature, 0) + 1
            validation_seed = self.rng.randrange(1 << 31)
            destination_port = batch[0].destination_port
            holdout_keys = largest_class(batch, candidate["masks"], self.inputs["network"])

            evidence, sequence = validate_model(
                self.oracle,
                candidate["masks"],
                self.inputs["network"],
                self.excluded,
                holdout_keys,
                validation_seed,
                destination_port,
                f"first-{first_count}-second-{second_count}",
                self.args.confirm_blocks,
                self.args.replay_cycles,
            )

            evidence.update(
                {
                    "selected_keys": candidate["selected_keys"],
                    "support": candidate["support"],
                    "masks": candidate["masks"],
                    "destination_port": destination_port,
                }
            )
            checkpoint["model_checks"].append(evidence)

            print(
                f"model {candidate['support']}/{candidate['selected_keys']}, "
                f"{candidate['class_bits']} class bits: {evidence['status']}",
                flush=True,
            )
            if sequence is None:
                continue

            self.write_validated_model(candidate, evidence, sequence)
            self.result.update(
                {
                    "status": "validated",
                    "model_output": str(self.args.model_output),
                    "schedule_output": str(self.args.schedule_output),
                    "selected_first_trials": first_count,
                    "selected_second_trials": second_count,
                    "active_class": evidence["active_class"],
                }
            )
            return True

        return False

    def second_stage(self, batch, first_count, first_row):
        calibration = []
        row = {
            "candidate_count": len(batch),
            "calibration": calibration,
            "training": [],
            "checkpoints": [],
            "packets_before_calibration": self.oracle.sent_packets,
        }
        first_row["second_runs"].append(row)
        subset_size, pilot = calibrate_group_size(
            self.oracle, batch, self.rng, f"second-{first_count}", calibration
        )
        row["subset_size"] = subset_size
        row["training"] = pilot
        row["packets_after_calibration"] = self.oracle.sent_packets

        expected_at_gate = self.args.early_abandon_checkpoint * (1 - subset_size / len(batch))
        row["expected_exclusions_at_gate"] = round(expected_at_gate, 2)
        if expected_at_gate < self.args.min_excluded_observations:
            row["skipped_reason"] = "too_few_candidate_exclusions_after_calibration"
            self.save()
            return False

        for second_count in self.inputs["second_points"]:
            if self.oracle.sent_packets >= self.args.max_online_packets:
                break
            if self.second_checkpoint(batch, first_count, second_count, subset_size, row):
                return True
            if row["checkpoints"][-1].get("abandoned_reason"):
                break

        return False

    def second_checkpoint(self, batch, first_count, second_count, subset_size, row):
        admissions = extend_training(
            self.oracle,
            batch,
            self.rng,
            row["training"],
            second_count,
            subset_size,
            "second-training",
        )

        checkpoint = {
            "trials": second_count,
            "admissions": admissions,
            "fits": [],
            "model_checks": [],
            "packets_after_training": self.oracle.sent_packets,
        }
        row["checkpoints"].append(checkpoint)
        print(
            f"first {first_count}, second {second_count}: {admissions} admissions",
            flush=True,
        )

        try:
            validated = self.validate_candidates(
                batch, row["training"], checkpoint, first_count, second_count
            )
        except ValueError as error:
            checkpoint["fit_error"] = str(error)
            self.save()
            return False

        checkpoint["packets_after_checks"] = self.oracle.sent_packets
        expected = second_count * (1 - subset_size / len(batch))
        checkpoint["expected_exclusions_per_candidate"] = round(expected, 2)
        if (
            not validated
            and second_count >= self.args.early_abandon_checkpoint
            and expected < self.args.min_excluded_observations
        ):
            checkpoint["abandoned_reason"] = "too_few_candidate_exclusions"

        self.save()
        return validated

    def first_checkpoint(self, first_count, subset_size):
        admissions = extend_training(
            self.oracle,
            self.pool,
            self.rng,
            self.result["first_training"],
            first_count,
            subset_size,
            "first-training",
        )
        row = {
            "trials": first_count,
            "admissions": admissions,
            "batch_checks": [],
            "second_runs": [],
            "packets_after_training": self.oracle.sent_packets,
        }
        self.result["first_checkpoints"].append(row)
        print(f"first {first_count}: {admissions} admissions", flush=True)

        try:
            ranking = rank_prefix(self.result["first_training"], len(self.pool), first_count)
            if not self.stable_ranking(first_count, ranking, row):
                self.save()
                return False
        except ValueError as error:
            row["error"] = str(error)
            self.save()
            return False

        batch, row["batch_checks"] = confirmed_batch(
            self.oracle,
            self.pool,
            ranking,
            self.inputs["batch_sizes"],
            f"first-{first_count}",
        )
        row["packets_after_batch_check"] = self.oracle.sent_packets
        if batch is None:
            self.save()
            return False

        return self.second_stage(batch, first_count, row)

    def run(self):
        empty = [
            bool(observed_call(self.oracle, self.oracle.trial, [], "empty-control"))
            for _ in range(3)
        ]
        self.result["empty_control"] = empty
        if any(empty):
            raise ValueError("empty control admitted the blocked target")

        subset_size, pilot = calibrate_group_size(
            self.oracle,
            self.pool,
            self.rng,
            "first",
            self.result["calibration"],
        )
        self.result["first_subset_size"] = subset_size
        self.result["first_training"] = pilot
        self.result["packets_after_first_calibration"] = self.oracle.sent_packets

        for first_count in self.inputs["first_points"]:
            if self.oracle.sent_packets >= self.args.max_online_packets:
                break
            if self.first_checkpoint(first_count, subset_size):
                return

        self.result["status"] = "budget_exhausted"
