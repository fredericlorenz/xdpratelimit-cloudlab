#!/usr/bin/env python3

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from no_key_trial_setup import WORKFLOW_STAGES, command_for_stage


def configuration(mode):
    return {
        "controller": {
            "remote_repository": "/local/repository",
            "command_timeout_seconds": 300,
        },
        "network": {
            "attacker_experiment_ip": "10.77.0.2",
            "victim_experiment_ip": "10.77.0.1",
        },
        "oracle": {
            "interface": "auto",
            "source_port": 50000,
            "destination_port": 1234,
            "chaff_port": 1235,
            "candidate_network": "10.100.0.0/16",
            "flush_network": "10.192.0.0/11",
        },
        "workflow": {
            "mode": mode,
            "quiet_ms": 2000,
            "max_quiet_ms": 120_000,
            "rounds": 3,
            "max_burst": 8,
            "initial_keys": 128,
            "max_keys": 512,
            "chaff_packets_per_key": 2,
            "profile_cycles": 3,
            "replay_cycles": 5,
            "max_online_packets": 4_000_000,
            "seed": 707,
            "rank_trials": 500,
            "rank_subset_size": 0,
            "rank_calibration_sizes": [4, 8, 12, 16],
            "rank_calibration_repeats": 12,
            "rank_evaluation_sizes": [16, 24, 32],
            "rank_prune": True,
            "blind_sizes": [16, 32, 64],
            "blind_trials": 20,
            "generalization_counts": [16, 20, 24],
            "generalization_seeds": [708, 709, 710],
            "generalization_repeats": 20,
            "rank_replay_cycles": 1000,
            "rank_replay_start_states": ["flush", "single-packet-flush"],
            "rank_replay_extra_keys": [0, 2],
            "class_minimal_cycles": 1000,
            "class_minimal_start_states": ["flush"],
            "class_minimal_extra_keys": [0, 2],
            "transfer_target_ports": [50002, 50004],
            "transfer_screen_blocks": 5,
            "transfer_cycles": 1000,
        },
    }


class NoKeyTrialSetupTests(unittest.TestCase):
    def test_workflows_have_explicit_stage_order(self):
        self.assertEqual(("profile", "direct"), WORKFLOW_STAGES["direct"])
        self.assertEqual(("profile", "rank", "rank-replay"), WORKFLOW_STAGES["rank"])
        self.assertEqual(("profile", "blind"), WORKFLOW_STAGES["blind"])
        self.assertEqual(
            ("profile", "class-model", "class-model-replay", "class-minimal", "class-transfer"),
            WORKFLOW_STAGES["class-model"],
        )
        self.assertEqual(
            ("profile", "rank", "rank-generalization"),
            WORKFLOW_STAGES["rank-generalization"],
        )

    def test_profile_and_rank_commands_use_configured_limits(self):
        config = configuration("rank")
        profile = command_for_stage(config, "/tmp/trial", "profile")
        rank = command_for_stage(config, "/tmp/trial", "rank")

        self.assertIn("4000000", map(str, profile))
        self.assertEqual("120000", str(profile[profile.index("--max-quiet-ms") + 1]))
        self.assertEqual("4,8,12,16", rank[rank.index("--calibration-sizes") + 1])
        self.assertEqual("16,24,32", rank[rank.index("--evaluation-sizes") + 1])
        self.assertNotIn("--no-prune", rank)

        config["workflow"]["rank_prune"] = False
        self.assertIn("--no-prune", command_for_stage(config, "/tmp/trial", "rank"))

    def test_rank_replay_command_lists_start_states_and_margins(self):
        command = command_for_stage(configuration("rank"), "/tmp/trial", "rank-replay")
        states = [command[i + 1] for i, value in enumerate(command) if value == "--start-state"]
        extras = [command[i + 1] for i, value in enumerate(command) if value == "--extra-keys"]

        self.assertEqual(["flush", "single-packet-flush"], states)
        self.assertEqual([0, 2], extras)
        self.assertIn("/tmp/trial/rank-result.json", command)

    def test_blind_command_contains_each_identity_count(self):
        command = command_for_stage(configuration("blind"), "/tmp/trial", "blind")
        counts = [command[index + 1] for index, value in enumerate(command) if value == "--count"]

        self.assertEqual([16, 32, 64], counts)
        self.assertNotIn("rss", " ".join(map(str, command)).lower())

    def test_class_model_commands_connect_learning_and_replay(self):
        config = configuration("class-model")
        learning = command_for_stage(config, "/tmp/trial", "class-model")
        replay = command_for_stage(config, "/tmp/trial", "class-model-replay")
        minimal = command_for_stage(config, "/tmp/trial", "class-minimal")
        transfer = command_for_stage(config, "/tmp/trial", "class-transfer")
        ports = [transfer[i + 1] for i, value in enumerate(transfer) if value == "--target-port"]
        extras = [minimal[i + 1] for i, value in enumerate(minimal) if value == "--extra-keys"]

        self.assertIn("/tmp/trial/class-model-schedule.json", learning)
        self.assertIn("/tmp/trial/class-model-schedule.json", replay)
        self.assertEqual("5", str(replay[replay.index("--cycles") + 1]))
        self.assertIn("/tmp/trial/rss-class-model.json", minimal)
        self.assertEqual([0, 2], extras)
        self.assertIn("/tmp/trial/rss-class-model.json", transfer)
        self.assertIn("/tmp/trial/class-minimal.json", transfer)
        self.assertEqual([50002, 50004], ports)
        self.assertNotIn("--class-bits", learning)

        config["workflow"]["class_bits"] = 2
        config["workflow"]["class_first_checkpoints"] = [200, 600, 1000]
        learning = command_for_stage(config, "/tmp/trial", "class-model")
        self.assertEqual(2, learning[learning.index("--class-bits") + 1])
        self.assertEqual("200,600,1000", learning[learning.index("--first-checkpoints") + 1])

    def test_rank_generalization_command_contains_counts_and_seeds(self):
        command = command_for_stage(
            configuration("rank-generalization"),
            "/tmp/trial",
            "rank-generalization",
        )
        counts = [command[index + 1] for index, value in enumerate(command) if value == "--count"]
        seeds = [
            command[index + 1] for index, value in enumerate(command) if value == "--holdout-seed"
        ]

        self.assertEqual([16, 20, 24], counts)
        self.assertEqual([708, 709, 710], seeds)
        self.assertIn("/tmp/trial/rank-result.json", command)


if __name__ == "__main__":
    unittest.main()
