#!/usr/bin/env python3

import copy
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from no_key_config import load_no_key_runs

CONFIG_ROOT = Path(__file__).resolve().parents[2] / "configs"


def workflow(mode, **stages):
    return {
        "mode": mode,
        "seed": 707,
        "chaff_packets_per_key": 2,
        "max_online_packets": 4_000_000,
        "profile": {
            "quiet_ms": 2000,
            "rounds": 3,
            "max_burst": 8,
            "initial_keys": 64,
            "max_keys": 512,
            "validation_cycles": 3,
        },
        **stages,
    }


def configuration():
    return {
        "version": 1,
        "controller": {
            "remote_repository": "/local/repository",
            "remote_trial_root": "/tmp/xdp-no-key-trials",
            "results_directory": "results/no-key",
            "command_timeout_seconds": 300,
            "ssh_options": ["-o", "BatchMode=yes"],
            "require_clean": True,
            "require_same_commit": True,
            "require_setup_ready": True,
            "build": True,
            "run_tests": True,
        },
        "network": {
            "victim_experiment_ip": "10.77.0.1",
            "attacker_experiment_ip": "10.77.0.2",
            "queue_count": 4,
            "stop_irqbalance": True,
            "disable_rps": True,
            "allow_queue_reconfiguration": True,
            "irq_affinity": {
                "enabled": True,
                "name_pattern": "mlx5_comp{queue}@",
                "cpus": [0, 1, 2, 3],
            },
            "blackhole_routes": ["10.100.0.0/16", "10.192.0.0/11"],
        },
        "rss": {"input_transform": "symmetric-or-xor", "apply_equal": True},
        "limiter": {
            "rate_pps": 1,
            "burst": 1,
            "entries_per_lru": 16,
            "key": "source",
            "map_mode": "percpu-local",
            "target_source": "10.77.0.2",
        },
        "oracle": {
            "interface": "auto",
            "source_port": 50000,
            "destination_port": 1234,
            "chaff_port": 1235,
            "candidate_network": "10.100.0.0/16",
            "flush_network": "10.192.0.0/11",
        },
        "workflow": workflow("direct", direct={"replay_cycles": 5}),
    }


def load_runs(document):
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "config.yaml"
        path.write_text(yaml.safe_dump(document), encoding="utf-8")
        return load_no_key_runs(path)


def load(document):
    return load_runs(document)[0]["settings"]


class NoKeyConfigurationTests(unittest.TestCase):
    def test_cloudlab_direct_class_model_and_blind_plans_are_valid(self):
        names = (
            "cloudlab/mlx5/no-key/direct.yaml",
            "cloudlab/mlx5/no-key/class-model.yaml",
            "cloudlab/mlx5/no-key/blind.yaml",
        )
        for name in names:
            with self.subTest(name=name):
                parsed = load_no_key_runs(CONFIG_ROOT / name)[0]["settings"]
                self.assertEqual("shared-local", parsed["limiter"]["map_mode"])
                self.assertEqual(16, parsed["limiter"]["entries_per_lru"])

    def test_cloudlab_rank_workflows_are_valid(self):
        names = (
            "cloudlab/mlx5/no-key/rank.yaml",
            "cloudlab/mlx5/no-key/rank-generalization.yaml",
        )
        for name in names:
            with self.subTest(name=name):
                parsed = load_no_key_runs(CONFIG_ROOT / name)[0]["settings"]
                self.assertEqual("shared-local", parsed["limiter"]["map_mode"])
                self.assertEqual(16, parsed["limiter"]["entries_per_lru"])

    def test_valid_local_lru_uses_per_partition_capacity(self):
        parsed = load(configuration())
        self.assertEqual(16, parsed["limiter"]["entries_per_lru"])
        self.assertNotIn("max_entries", parsed["limiter"])

    def test_common_lru_uses_total_map_capacity(self):
        document = configuration()
        document["limiter"]["map_mode"] = "shared-global"
        document["limiter"]["max_entries"] = 64
        del document["limiter"]["entries_per_lru"]
        parsed = load(document)
        self.assertEqual(64, parsed["limiter"]["max_entries"])

    def test_refill_cap_defaults_to_the_calibrator_and_bounds_the_quiet_period(self):
        self.assertEqual(30_000, load(configuration())["workflow"]["max_quiet_ms"])

        document = configuration()
        document["workflow"]["profile"]["max_quiet_ms"] = 1000
        with self.assertRaisesRegex(ValueError, "must not exceed"):
            load(document)

    def test_rss_key_defaults_to_the_nic_and_rejects_unknown_sources(self):
        self.assertEqual("nic", load(configuration())["rss"]["key"])

        document = configuration()
        document["rss"]["key"] = "random"
        with self.assertRaisesRegex(ValueError, "rss.key must be one of"):
            load(document)

    def test_ambiguous_entries_field_is_rejected(self):
        document = configuration()
        document["limiter"]["entries"] = 64
        with self.assertRaisesRegex(ValueError, "limiter fields"):
            load(document)

    def test_target_must_be_the_attacker_flow(self):
        document = configuration()
        document["limiter"]["target_source"] = "10.77.0.3"
        with self.assertRaisesRegex(ValueError, "attacker's own"):
            load(document)

    def test_blackholes_must_exactly_cover_spoofed_pools(self):
        document = configuration()
        document["network"]["blackhole_routes"] = ["10.100.0.0/16"]
        with self.assertRaisesRegex(ValueError, "exactly cover"):
            load(document)

    def test_candidate_pool_excludes_network_and_broadcast_addresses(self):
        document = configuration()
        document["oracle"]["candidate_network"] = "10.100.0.0/30"
        document["network"]["blackhole_routes"][0] = "10.100.0.0/30"
        document["workflow"]["profile"]["initial_keys"] = 2
        document["workflow"]["profile"]["max_keys"] = 2
        load(document)

        document["workflow"]["profile"]["max_keys"] = 3
        with self.assertRaisesRegex(ValueError, "max_keys exceeds"):
            load(document)

    def test_irq_affinity_requires_distinct_cpus(self):
        document = configuration()
        document["network"]["irq_affinity"]["cpus"] = [0, 0, 1, 1]
        with self.assertRaisesRegex(ValueError, "distinct CPUs"):
            load(document)

    def test_netem_is_optional_and_validated(self):
        document = configuration()
        document["network"]["netem"] = {"victim": {"delay_ms": 20, "jitter_us": 500}}
        parsed = load(document)
        self.assertEqual(100_000, parsed["network"]["netem"]["victim"]["limit_packets"])

        document["network"]["netem"] = {"router": {"delay_ms": 20, "jitter_us": 0}}
        with self.assertRaisesRegex(ValueError, "network.netem must specify"):
            load(document)

    def test_matrix_runs_one_validated_trial_per_arm_and_seed(self):
        defaults = configuration()
        controller = defaults.pop("controller")
        del defaults["version"]
        experiments = [
            {
                "name": "local",
                "matrix": {"limiter.entries_per_lru": [16, 64], "workflow.seed": [707, 708]},
            },
            {
                "name": "common",
                "overrides": {
                    "limiter": {
                        "map_mode": "shared-global",
                        "entries_per_lru": None,
                        "max_entries": 64,
                    }
                },
            },
        ]
        document = {
            "version": 1,
            "controller": controller,
            "defaults": defaults,
            "experiments": experiments,
        }

        runs = load_runs(document)
        self.assertEqual(
            [
                ("local_lru-entries-16", 707),
                ("local_lru-entries-16", 708),
                ("local_lru-entries-64", 707),
                ("local_lru-entries-64", 708),
                ("common", 707),
            ],
            [(run["arm"], run["settings"]["workflow"]["seed"]) for run in runs],
        )
        self.assertEqual(
            {"max_entries": 64},
            {
                key: value
                for key, value in runs[-1]["settings"]["limiter"].items()
                if "entries" in key
            },
        )

        experiments.append(experiments[1])
        with self.assertRaisesRegex(ValueError, "must not repeat an arm"):
            load_runs(document)

    def test_rank_defaults_are_added_without_mutating_fixture(self):
        document = configuration()
        document["workflow"] = workflow("rank", rank={}, replay={})
        document["workflow"]["profile"]["initial_keys"] = 128
        original = copy.deepcopy(document)
        parsed = load(document)
        self.assertEqual(500, parsed["workflow"]["rank_trials"])
        self.assertEqual([0, 2], parsed["workflow"]["rank_replay_extra_keys"])
        self.assertNotIn("rank_trials", original["workflow"])

    def test_rank_generalization_defaults_are_validated(self):
        document = configuration()
        document["workflow"] = workflow("rank-generalization", rank={}, generalization={})
        document["workflow"]["profile"]["initial_keys"] = 128
        parsed = load(document)

        self.assertEqual([16, 20, 24], parsed["workflow"]["generalization_counts"])
        self.assertEqual(20, parsed["workflow"]["generalization_repeats"])

        document["workflow"]["generalization"]["seeds"] = [708, 708]
        with self.assertRaisesRegex(ValueError, "must not contain duplicates"):
            load(document)

    def test_blind_sweep_settings_are_validated(self):
        document = configuration()
        document["workflow"] = workflow("blind", blind={"sizes": [16, 32, 64], "trials": 20})

        parsed = load(document)
        self.assertEqual([16, 32, 64], parsed["workflow"]["blind_sizes"])

        document["workflow"]["blind"]["sizes"] = [16, 16]
        with self.assertRaisesRegex(ValueError, "must not contain duplicates"):
            load(document)

    def test_unsafe_remote_trial_root_is_rejected(self):
        document = configuration()
        document["controller"]["remote_trial_root"] = "/tmp/.."
        with self.assertRaisesRegex(ValueError, "direct child of /tmp"):
            load(document)


if __name__ == "__main__":
    unittest.main()
