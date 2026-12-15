#!/usr/bin/env python3

import copy
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import experiment_config


def defaults():
    return {
        "network": {
            "victim_experiment_ip": "10.77.0.1",
            "attacker_experiment_ip": "10.77.0.2",
            "queue_count": 4,
            "stop_irqbalance": True,
            "disable_rps": True,
            "blackhole_routes": ["10.100.0.0/16"],
            "irq_affinity": {
                "enabled": True,
                "name_pattern": "mlx5_comp{queue}@",
                "cpus": [0, 1, 2, 3],
            },
        },
        "rss": {"input_transform": "symmetric-or-xor", "apply_equal": True},
        "limiter": {
            "rate_pps": 1,
            "burst": 10,
            "entries_per_lru": 16,
            "max_entries": 64,
            "key": "source",
            "map_mode": "percpu-local",
            "target_source": "10.77.0.2",
        },
        "traffic": {
            "destination": "10.77.0.1",
            "source": "10.77.0.2",
            "key": "source",
            "protocol": "udp",
            "target_queue": None,
            "keys": 256,
            "packets_per_key": 2,
            "rate_pps": 0,
            "source_port": 50000,
            "destination_port": 1234,
            "warmup_packets": 11,
            "retry_packets": 1,
            "deadline_ms": 900,
            "chaff": "steered",
            "dry_run_first": True,
        },
        "verification": {"expect": "reset", "drain_seconds": 1.0},
        "cleanup": {"detach": True},
    }


class ConfigurationTests(unittest.TestCase):
    def test_example_configs(self):
        root = Path(__file__).resolve().parents[2]
        _, single = experiment_config.load_configuration(
            root / "configs/cloudlab/mlx5/baseline/smoke.yaml"
        )
        _, matrix = experiment_config.load_configuration(
            root / "configs/cloudlab/mlx5/baseline/sweep.yaml"
        )
        self.assertEqual(1, len(single))
        self.assertEqual(108, len(matrix))
        self.assertEqual(108, len({trial["name"] for trial in matrix}))
        settings = single[0]["settings"]
        self.assertEqual(["10.100.0.0/16"], settings["network"]["blackhole_routes"])
        self.assertEqual(900, settings["traffic"]["deadline_ms"])
        self.assertFalse(settings["limiter"]["validate_senders"])
        self.assertFalse(settings["traffic"]["echo_endpoint"])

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

    def test_cloudlab_mlx5_characterization_configs_expand_with_targeted_conditions(self):
        root = Path(__file__).resolve().parents[2]
        expected_trials = {
            "cloudlab/mlx5/characterization/topology/queue-count.yaml": 9,
            "cloudlab/mlx5/characterization/capacity/local-capacity.yaml": 18,
            "cloudlab/mlx5/characterization/maps/controls.yaml": 9,
            "cloudlab/mlx5/characterization/sensitivity/traffic.yaml": 36,
            "cloudlab/mlx5/characterization/sensitivity/limiter.yaml": 24,
            "cloudlab/mlx5/characterization/steering/rss-transform-check.yaml": 6,
        }
        expanded = {}
        for filename, count in expected_trials.items():
            with self.subTest(config=filename):
                _, trials = experiment_config.load_configuration(root / "configs" / filename)
                self.assertEqual(count, len(trials))
                self.assertEqual(count, len({trial["name"] for trial in trials}))
                expanded[filename] = trials

        queue_trials = expanded["cloudlab/mlx5/characterization/topology/queue-count.yaml"]
        queue_cpu_pairs = {
            (
                trial["settings"]["network"]["queue_count"],
                tuple(trial["settings"]["network"]["irq_affinity"]["cpus"]),
            )
            for trial in queue_trials
        }
        self.assertEqual(
            {(1, (0,)), (4, (0, 1, 2, 3)), (8, (0, 1, 2, 3, 4, 5, 6, 7))},
            queue_cpu_pairs,
        )

        capacity_trials = expanded["cloudlab/mlx5/characterization/capacity/local-capacity.yaml"]
        capacity_expectations = {
            (
                trial["settings"]["limiter"]["entries_per_lru"],
                trial["settings"]["verification"]["expect"],
            )
            for trial in capacity_trials
        }
        self.assertEqual(
            {
                (64, "reset"),
                (128, "reset"),
                (192, "reset"),
                (256, "either"),
                (320, "retained"),
                (512, "retained"),
            },
            capacity_expectations,
        )

        map_trials = expanded["cloudlab/mlx5/characterization/maps/controls.yaml"]
        map_expectations = {
            (trial["settings"]["limiter"]["map_mode"], trial["settings"]["verification"]["expect"])
            for trial in map_trials
        }
        self.assertEqual(
            {("shared-local", "reset"), ("shared-global", "reset"), ("hash-shared", "retained")},
            map_expectations,
        )

    def test_proxmox_example_does_not_require_cloudlab_setup_marker(self):
        root = Path(__file__).resolve().parents[2]
        path = root / "configs/proxmox/virtio/smoke.yaml"
        if not path.exists():
            self.skipTest("Proxmox configuration is not included in this checkout")
        controller, trials = experiment_config.load_configuration(path)
        self.assertEqual(1, len(trials))
        self.assertFalse(controller["require_setup_ready"])

    def test_config_version_must_be_an_integer(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.yaml"
            for version in (True, 1.0):
                with self.subTest(version=version):
                    document = {
                        "version": version,
                        "defaults": defaults(),
                        "experiments": [{"name": "single"}],
                    }
                    path.write_text(yaml.safe_dump(document), encoding="utf-8")
                    with self.assertRaisesRegex(ValueError, "configuration version must be 1"):
                        experiment_config.load_configuration(path)

    def test_remote_trial_root_must_be_directly_under_tmp(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.yaml"
            for root in ("/var/tmp/trials", "/tmp/.", "/tmp/..", "/tmp/.hidden"):
                with self.subTest(root=root):
                    document = {
                        "version": 1,
                        "controller": {"remote_trial_root": root},
                        "defaults": defaults(),
                        "experiments": [{"name": "single"}],
                    }
                    path.write_text(yaml.safe_dump(document), encoding="utf-8")
                    with self.assertRaisesRegex(ValueError, "direct child of /tmp"):
                        experiment_config.load_configuration(path)

    def test_drain_seconds_must_be_finite(self):
        for value in (float("nan"), float("inf"), float("-inf")):
            with self.subTest(value=value):
                trial = defaults()
                trial["verification"]["drain_seconds"] = value
                with self.assertRaisesRegex(ValueError, "drain_seconds.*finite"):
                    experiment_config.validate_trial(trial)

    def test_ordinal_irq_matching_does_not_require_queue_placeholder(self):
        trial = defaults()
        affinity = trial["network"]["irq_affinity"]
        affinity["match_mode"] = "ordinal"
        affinity["name_pattern"] = "TxRx-"
        experiment_config.validate_trial(trial)

    def test_name_irq_matching_requires_queue_placeholder(self):
        trial = defaults()
        trial["network"]["irq_affinity"]["name_pattern"] = "TxRx-"
        with self.assertRaisesRegex(ValueError, "must contain.*queue"):
            experiment_config.validate_trial(trial)

    def test_routes_and_deadline_are_derived(self):
        trial = defaults()
        del trial["network"]["blackhole_routes"]
        del trial["traffic"]["deadline_ms"]
        trial["traffic"]["keys"] = 65536
        trial["limiter"]["rate_pps"] = 4
        experiment_config.validate_trial(trial)
        self.assertEqual(["10.100.0.0/15"], trial["network"]["blackhole_routes"])
        self.assertEqual(225, trial["traffic"]["deadline_ms"])

    def test_single_experiment(self):
        document = {"defaults": defaults(), "experiments": [{"name": "single"}]}
        trials = experiment_config.expand_experiments(document)
        self.assertEqual(1, len(trials))
        self.assertEqual("single", trials[0]["name"])

    def test_matrix_is_cartesian_product_with_repetitions(self):
        document = {
            "defaults": defaults(),
            "experiments": [
                {
                    "name": "sweep",
                    "repetitions": 2,
                    "matrix": {
                        "limiter.map_mode": ["percpu-local", "shared-local"],
                        "limiter.entries_per_lru": [16, 32],
                        "traffic.chaff": ["steered", "random"],
                    },
                }
            ],
        }
        trials = experiment_config.expand_experiments(document)
        self.assertEqual(16, len(trials))
        self.assertEqual(
            {16, 32}, {trial["settings"]["limiter"]["entries_per_lru"] for trial in trials}
        )
        self.assertEqual(
            "sweep_mode-percpu-local_lru-entries-16_chaff-steered_r01",
            trials[0]["name"],
        )
        self.assertTrue(
            all("." not in trial["name"] and "__" not in trial["name"] for trial in trials)
        )

    def test_overrides_are_merged_before_matrix(self):
        document = {
            "defaults": defaults(),
            "experiments": [
                {
                    "name": "controls",
                    "overrides": {"verification": {"expect": "retained"}},
                    "matrix": {"limiter.map_mode": ["hash-shared", "hash-percpu"]},
                }
            ],
        }
        trials = experiment_config.expand_experiments(document)
        self.assertEqual(2, len(trials))
        self.assertTrue(
            all(trial["settings"]["verification"]["expect"] == "retained" for trial in trials)
        )

    def test_capacity_field_depends_on_map_mode(self):
        trial = defaults()
        del trial["limiter"]["entries_per_lru"]
        with self.assertRaisesRegex(ValueError, "entries_per_lru"):
            experiment_config.validate_trial(trial)

        trial = defaults()
        trial["limiter"]["map_mode"] = "shared-global"
        del trial["limiter"]["max_entries"]
        with self.assertRaisesRegex(ValueError, "max_entries"):
            experiment_config.validate_trial(trial)

    def test_missteered_expectation_requires_a_different_sender_transform(self):
        trial = defaults()
        trial["verification"]["expect"] = "missteered"
        with self.assertRaisesRegex(ValueError, "prediction_transform"):
            experiment_config.validate_trial(trial)

        trial["traffic"]["prediction_transform"] = "none"
        experiment_config.validate_trial(trial)

        trial["traffic"]["chaff"] = "random"
        with self.assertRaisesRegex(ValueError, "requires steered chaff"):
            experiment_config.validate_trial(trial)

    def test_unknown_matrix_path_is_rejected(self):
        document = {
            "defaults": defaults(),
            "experiments": [{"name": "bad", "matrix": {"limiter.typo": [1]}}],
        }
        with self.assertRaisesRegex(ValueError, "matrix path"):
            experiment_config.expand_experiments(document)

    def test_target_and_attacker_source_must_match(self):
        trial = copy.deepcopy(defaults())
        trial["limiter"]["target_source"] = "10.77.0.3"
        with self.assertRaisesRegex(ValueError, "target_source"):
            experiment_config.validate_trial(trial)

    def test_expected_nic_requires_driver_model_and_link_speed(self):
        trial = defaults()
        trial["network"]["expected_nic"] = {
            "driver": "ice",
            "model": "E810-XXV",
            "link_speed_mbps": 25000,
        }
        experiment_config.validate_trial(trial)

        trial["network"]["expected_nic"]["link_speed_mbps"] = 0
        with self.assertRaisesRegex(ValueError, "link_speed_mbps"):
            experiment_config.validate_trial(trial)

    def test_expected_nic_rejects_explicit_null(self):
        trial = defaults()
        trial["network"]["expected_nic"] = None
        with self.assertRaisesRegex(ValueError, "network.expected_nic"):
            experiment_config.validate_trial(trial)


if __name__ == "__main__":
    unittest.main()
