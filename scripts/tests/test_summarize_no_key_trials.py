#!/usr/bin/env python3

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from summarize_no_key_trials import summarize


def write_rank_trial(root, seed, status, selected_size, admitted, arm="rank"):
    trial = root / f"no-key-{arm}-seed-{seed}"
    trial.mkdir()
    files = {
        "oracle-profile.json": {"total_packets_sent": 9000},
        "working-set.json": {"total_packets_sent": 8000},
        "rank-result.json": {"packets_sent": 1000},
        "ground-truth.json": {"ranked_set": {"target_queue_fraction": 1.0}},
    }
    for name, content in files.items():
        (trial / name).write_text(json.dumps(content), encoding="utf-8")

    manifest = {
        "kind": "no_key_trial",
        "arm": arm,
        "status": status,
        "settings": {
            "controller": {"results_directory": "results/no-key/rank"},
            "workflow": {"mode": "rank", "seed": seed},
        },
        "victim_verification": {"outcome": "reset-confirmed", "confirmed_reset_lower_bound": 3},
        "stages": {
            "profile": {
                "started_utc": "2026-12-25T10:00:00+00:00",
                "finished_utc": "2026-12-25T10:00:10+00:00",
                "artifacts": ["oracle-profile.json", "working-set.json"],
            },
            "rank": {
                "started_utc": "2026-12-25T10:00:10+00:00",
                "finished_utc": "2026-12-25T10:01:00+00:00",
                "artifacts": ["rank-result.json"],
            },
        },
        "workflow_outcome": {
            "selected_size": selected_size,
            "holdout_admitted": 30,
            "holdout_observations": 30,
            "replays": [
                {"start_state": "flush", "extra_keys": 0, "cycles": 100, "admitted": admitted}
            ],
        },
    }
    (trial / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")


class SummarizeNoKeyTrialsTests(unittest.TestCase):
    def test_trials_of_one_arm_are_pooled(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write_rank_trial(root, 707, "passed", 17, 99)
            write_rank_trial(root, 708, "passed", 19, 97)
            write_rank_trial(root, 709, "failed", 40, 0)
            write_rank_trial(root, 707, "passed", 70, 100, arm="rank_lru-entries-64")
            summary = summarize([root])

        # Arms of one results directory stay apart
        self.assertEqual(
            ["rank", "rank_lru-entries-64"], [group["arm"] for group in summary["arms"]]
        )
        group = summary["arms"][0]
        self.assertEqual(
            (3, 2, [707, 708, 709]), (group["trials"], group["passed"], group["seeds"])
        )
        # One stage process writes both profile artifacts, so its packets are not added twice
        self.assertEqual(10_000, summary["trials"][0]["packets"])
        self.assertEqual(60.0, group["median_seconds"])
        self.assertEqual(18, group["median_selected_size"])
        self.assertEqual({"cycles": 200, "admitted": 196}, group["replays"]["flush +0"])


if __name__ == "__main__":
    unittest.main()
