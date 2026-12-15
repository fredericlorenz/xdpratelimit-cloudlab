#!/usr/bin/env python3

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import experiment_config
from test_experiment_config import defaults


class SenderValidationConfigurationTests(unittest.TestCase):
    def test_sender_validation_pair(self):
        root = Path(__file__).resolve().parents[2]
        _, trials = experiment_config.load_configuration(
            root / "configs/cloudlab/mlx5/mitigations/sender-validation.yaml"
        )

        self.assertEqual(
            [False] * 30 + [True] * 30,
            [trial["settings"]["limiter"]["validate_senders"] for trial in trials],
        )
        self.assertEqual(
            [True] * 60, [trial["settings"]["traffic"]["echo_endpoint"] for trial in trials]
        )
        self.assertEqual(
            [10] * 60,
            [trial["settings"]["limiter"]["validation_lifetime_seconds"] for trial in trials],
        )
        self.assertEqual(
            ["either"] * 60, [trial["settings"]["verification"]["expect"] for trial in trials]
        )

    def test_sender_validation_controls_have_valid_types_and_cleanup(self):
        trial = defaults()
        trial["limiter"]["validate_senders"] = "true"
        with self.assertRaisesRegex(ValueError, "limiter.validate_senders"):
            experiment_config.validate_trial(trial)
        trial["limiter"]["validate_senders"] = True
        trial["cleanup"]["detach"] = False
        with self.assertRaisesRegex(ValueError, "cleanup.detach"):
            experiment_config.validate_trial(trial)

        trial = defaults()
        trial["limiter"]["validation_lifetime_seconds"] = 0
        with self.assertRaisesRegex(ValueError, "limiter.validation_lifetime_seconds"):
            experiment_config.validate_trial(trial)

        trial = defaults()
        trial["traffic"]["echo_endpoint"] = "true"
        with self.assertRaisesRegex(ValueError, "traffic.echo_endpoint"):
            experiment_config.validate_trial(trial)


if __name__ == "__main__":
    unittest.main()
