#!/usr/bin/env python3

import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import experiment_config
from test_experiment_config import defaults


class ProtectedStateConfigurationTests(unittest.TestCase):
    def test_focused_penalty_sketch_configs_expand(self):
        root = Path(__file__).resolve().parents[2] / "configs/cloudlab/mlx5/mitigations"
        expected = {
            "eviction": 40,
            "fresh-sources": 120,
            "layout": 60,
            "validation": 40,
            "hot-path": 20,
        }

        for name, count in expected.items():
            with self.subTest(name=name):
                _, trials = experiment_config.load_configuration(
                    root / f"penalty-sketch-{name}.yaml"
                )
                self.assertEqual(count, len(trials))
                self.assertEqual(count, len({trial["name"] for trial in trials}))

                if name in ("fresh-sources", "layout"):
                    self.assertTrue(
                        all(
                            t["settings"]["limiter"]["burst"] == 1
                            and t["settings"]["traffic"]["packets_per_key"] == 1
                            for t in trials
                        )
                    )

                if name == "layout":
                    self.assertEqual(
                        {4096},
                        {
                            t["settings"]["limiter"]["sketch_rows"]
                            * t["settings"]["limiter"]["sketch_columns"]
                            for t in trials
                        },
                    )

                if name == "fresh-sources":
                    self.assertTrue(
                        {64, 512} <= {t["settings"]["limiter"]["sketch_columns"] for t in trials}
                    )
                if name == "hot-path":
                    self.assertEqual(
                        {1, 2, 3, 4}, {t["settings"]["limiter"]["sketch_rows"] for t in trials}
                    )

    def test_live_contention_configs_expand_as_paired_conditions(self):
        root = Path(__file__).resolve().parents[2] / "configs/cloudlab/mlx5/mitigations"
        for queues in (1, 4):
            with self.subTest(queues=queues):
                _, trials = experiment_config.load_configuration(
                    root / f"penalty-sketch-live-contention-{queues}q.yaml"
                )
                self.assertEqual(36, len(trials))
                conditions = {}
                for trial in trials:
                    settings = trial["settings"]
                    key = (
                        settings["live_contention"]["flows"],
                        settings["traffic"]["rate_pps"],
                        settings["traffic"]["flow_seed"],
                    )
                    conditions.setdefault(key, set()).add(settings["limiter"]["sketch_rows"])
                self.assertTrue(all(rows == {0, 3} for rows in conditions.values()))

    def test_sketch_benchmark_requires_sketch_alone(self):
        trial = defaults()
        trial["limiter"].update(map_mode="shared-local", sketch_rows=3, sketch_seed=1)
        trial["benchmark"] = {"kind": "sketch-hot-path", "repeat": 100000, "rounds": 20}
        experiment_config.validate_trial(copy.deepcopy(trial))
        trial["limiter"]["validate_senders"] = True
        with self.assertRaisesRegex(ValueError, "sketch alone"):
            experiment_config.validate_trial(copy.deepcopy(trial))
        trial["limiter"]["validate_senders"] = False
        trial["benchmark"]["rounds"] = 101
        with self.assertRaisesRegex(ValueError, "benchmark.rounds"):
            experiment_config.validate_trial(copy.deepcopy(trial))

    def test_penalty_sketch_requires_shared_source_state_and_power_of_two_width(self):
        trial = defaults()
        trial["limiter"].update(sketch_rows=3, sketch_columns=4096, sketch_seed=7)
        with self.assertRaisesRegex(ValueError, "penalty sketch requires"):
            experiment_config.validate_trial(copy.deepcopy(trial))
        trial["limiter"]["map_mode"] = "shared-local"
        experiment_config.validate_trial(copy.deepcopy(trial))
        trial["limiter"]["sketch_columns"] = 4095
        with self.assertRaisesRegex(ValueError, "power of two"):
            experiment_config.validate_trial(copy.deepcopy(trial))
        trial["limiter"]["sketch_columns"] = 4096
        trial["limiter"]["sketch_rows"] = 5
        with self.assertRaisesRegex(ValueError, "limiter.sketch_rows"):
            experiment_config.validate_trial(copy.deepcopy(trial))
        trial["limiter"]["sketch_rows"] = 0
        with self.assertRaisesRegex(ValueError, "limiter.sketch_seed requires"):
            experiment_config.validate_trial(copy.deepcopy(trial))

    def test_penalty_modes_are_mutually_exclusive(self):
        trial = defaults()
        trial["limiter"].update(map_mode="shared-local", sketch_rows=3, protpen_table_buckets=16)
        with self.assertRaisesRegex(ValueError, "mutually exclusive"):
            experiment_config.validate_trial(trial)

        trial["limiter"]["protpen_table_buckets"] = 0
        trial["limiter"]["program_variant"] = "table"
        with self.assertRaisesRegex(ValueError, "program_variant conflicts"):
            experiment_config.validate_trial(trial)
        trial["limiter"].update(sketch_rows=0, program_variant="sketch")
        experiment_config.validate_trial(trial)

    def test_protpen_table_requires_source_shared_local_and_power_of_two_buckets(self):
        trial = defaults()
        trial["limiter"].update(
            map_mode="shared-local",
            protpen_table_buckets=1024,
            protpen_table_ways=4,
            protpen_table_seed=1,
        )
        experiment_config.validate_trial(trial)

        for field, value in (
            ("protpen_table_buckets", 1000),
            ("protpen_table_ways", 9),
            ("map_mode", "percpu-local"),
            ("key", "flow"),
        ):
            invalid = copy.deepcopy(trial)
            invalid["limiter"][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                experiment_config.validate_trial(invalid)

        trial["limiter"]["protpen_table_buckets"] = 0
        with self.assertRaisesRegex(ValueError, "protpen_table_seed"):
            experiment_config.validate_trial(trial)


if __name__ == "__main__":
    unittest.main()
