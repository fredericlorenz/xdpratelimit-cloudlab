#!/usr/bin/env python3

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import experiment_config
from test_experiment_config_timing import timing_trial


def document(routes=("10.100.0.0/14", "10.192.0.0/11")):
    """Five ranking runs of pool 805 followed by a ranked and a random replay."""
    ranking = timing_trial(blind_candidates=True, seed=805, order_seed=1)
    ranking["network"]["blackhole_routes"] = list(routes)
    replay = {
        "timing": None,
        "limiter": {"burst": 1, "target_source": "10.77.0.2"},
        "verification": {"expect": "either", "drain_seconds": 0.5},
        "replay": {
            "ranking_from": "ranking",
            "selection": "ranked",
            "selected_count": 32,
            "prefix_sizes": [16, 32],
            "cycles": 10,
        },
    }
    return {
        "defaults": ranking,
        "experiments": [
            {"name": "ranking", "matrix": {"timing.order_seed": [1, 2, 3, 4, 5]}},
            {
                "name": "replay",
                "overrides": replay,
                "matrix": {"replay.selection": ["ranked", "random"]},
            },
        ],
    }


class ReplayConfigurationTests(unittest.TestCase):
    def test_replay_trials_drop_timing_and_follow_their_ranking_runs(self):
        trials = experiment_config.expand_experiments(document())

        replays = [trial for trial in trials if trial["experiment"] == "replay"]
        self.assertEqual(
            ["replay_selection-ranked", "replay_selection-random"],
            [trial["name"] for trial in replays],
        )
        self.assertNotIn("timing", replays[0]["settings"])

        reordered = document()
        reordered["experiments"].reverse()
        with self.assertRaisesRegex(ValueError, "names no earlier experiment: ranking"):
            experiment_config.expand_experiments(reordered)

    def test_seeded_rss_keys_follow_the_timing_pool(self):
        seeded = document()
        seeded["defaults"]["rss"]["key"] = "seeded"
        trials = experiment_config.expand_experiments(seeded)
        self.assertEqual({805}, {trial["settings"]["rss"]["key_seed"] for trial in trials})

        mixed = document()
        mixed["experiments"][1]["overrides"]["rss"] = {"key": "seeded"}
        with self.assertRaisesRegex(ValueError, "must rank runs with a seeded key"):
            experiment_config.expand_experiments(mixed)

    def test_replay_routes_cover_the_flush_network(self):
        with self.assertRaisesRegex(ValueError, "do not cover the replay flush network"):
            experiment_config.expand_experiments(document(routes=["10.100.0.0/14"]))


if __name__ == "__main__":
    unittest.main()
