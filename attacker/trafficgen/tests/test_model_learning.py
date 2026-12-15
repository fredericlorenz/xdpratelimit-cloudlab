"""Offline checks for adaptive RSS-class model learning."""

import random
import types
import unittest
from dataclasses import asdict

from no_key_attack.model_learning import (
    calibrate_group_size,
    mask_signature,
    observed_call,
    parse_counts,
    validate_model,
)
from no_key_attack.learn_class_model import parser
from no_key_attack.network_oracle import IncompleteTrialError, OracleError
from no_key_attack.rss_class_model import syndrome, tuple_vector


MASKS = ((0xACE1 << 16) | 0x0105, (0x531B << 16) | 0x0402)


class GroupCalibrationTests(unittest.TestCase):
    def test_calibration_finds_groups_near_the_admission_threshold(self):
        class ThresholdOracle:
            def __init__(self):
                self.trials = 0

            def trial(self, group, _label):
                self.trials += 1
                return sum(item % 4 == 0 for item in group) >= 12

        oracle = ThresholdOracle()
        records = []
        size, pilot = calibrate_group_size(
            oracle, list(range(128)), random.Random(31), "test", records
        )
        self.assertGreater(size, 25)
        self.assertLess(size, 80)
        self.assertEqual(len(pilot), 25)
        self.assertGreaterEqual(sum(row["admitted"] for row in pilot), 7)
        self.assertLessEqual(sum(row["admitted"] for row in pilot), 18)
        self.assertEqual(oracle.trials, sum(row["trials"] for row in records))


class RetryTests(unittest.TestCase):
    def test_only_incomplete_trials_are_retried_and_recorded(self):
        class FlakyOracle:
            settings = types.SimpleNamespace(recovery_wait_ms=0)

            def __init__(self):
                self.retry_events = []
                self.sent_packets = 0

            def trial(self, _flows, _label):
                self.sent_packets += 1
                if self.sent_packets == 1:
                    raise IncompleteTrialError("partial refill")
                return True

        oracle = FlakyOracle()
        self.assertTrue(observed_call(oracle, oracle.trial, [], "retry"))
        self.assertEqual(oracle.sent_packets, 2)
        self.assertEqual(len(oracle.retry_events), 1)

        def hard_failure(_flows, _label):
            raise OracleError("packet budget exhausted")

        with self.assertRaisesRegex(OracleError, "budget exhausted"):
            observed_call(oracle, hard_failure, [], "hard-failure")
        self.assertEqual(len(oracle.retry_events), 1)


class ModelValidationTests(unittest.TestCase):
    def test_validation_identifies_one_class_and_preserves_packet_repeats(self):
        class ClassOracle:
            settings = types.SimpleNamespace(
                recovery_wait_ms=0,
                chaff_packets_per_key=3,
            )

            def __init__(self):
                self.retry_events = []
                self.sent_packets = 0

            def trial(self, flows, _label):
                classes = {
                    syndrome(tuple_vector(asdict(flow), "10.100.0.0/16"), MASKS) for flow in flows
                }
                self.sent_packets += len(flows)
                return classes == {2}

            def cycle(self, flows, cycles, _label):
                return [self.trial(flows, "cycle")] * cycles

        excluded = {"10.100.0.1"}
        result, sequence = validate_model(
            ClassOracle(),
            MASKS,
            "10.100.0.0/16",
            excluded,
            count=8,
            seed=7,
            destination_port=1235,
            label="model",
            blocks=4,
            replay_cycles=10,
        )
        self.assertEqual(result["status"], "validated")
        self.assertEqual(result["active_class"], 2)
        self.assertEqual(len(sequence), 24)
        self.assertEqual(len(excluded), 9)

    def test_mask_signature_does_not_depend_on_the_chosen_basis(self):
        first, second = MASKS
        self.assertEqual(mask_signature((first, second)), mask_signature((second, first ^ second)))


class ParsingTests(unittest.TestCase):
    def test_counts_are_sorted_and_deduplicated(self):
        self.assertEqual(parse_counts("12,4,8,4"), [4, 8, 12])
        with self.assertRaisesRegex(ValueError, "positive"):
            parse_counts("0,4")

    def test_class_model_cli_preserves_experiment_defaults(self):
        args = parser().parse_args(
            [
                "--source-file",
                "pool.json",
                "--source-network",
                "10.100.0.0/16",
                "--output",
                "result.json",
                "--model-output",
                "model.json",
                "--schedule-output",
                "schedule.json",
            ]
        )
        self.assertEqual(20_000, args.fit_attempts)
        self.assertEqual(1_000, args.replay_cycles)


if __name__ == "__main__":
    unittest.main()
