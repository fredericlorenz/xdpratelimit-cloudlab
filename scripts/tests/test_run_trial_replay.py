#!/usr/bin/env python3

import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_trial
from experiment_config_replay import REPLAY_DEFAULTS
from run_trial_replay import NO_RESET, build_schedule, verify_replay
from test_run_trial import defaults


def replay_settings(expect="either"):
    settings = defaults()
    settings["verification"]["expect"] = expect
    settings["replay"] = {
        "ranking_from": "ranking",
        "selection": "random",
        "selected_count": 32,
        "prefix_sizes": [16, 32],
        "cycles": 2,
    }
    return settings


def summary(*admissions):
    """A replay summary with one attempt per prefix and the given admissions per attempt."""
    attempts = [
        {"candidate_count": size, "admissions": list(rows), "status": "failed"}
        for size, rows in zip((16, 32), admissions)
    ]
    complete = bool(admissions[-1]) and all(admissions[-1])
    return {
        "schema_version": 1,
        "method": "saved-schedule-replay",
        "requested_cycles": 2,
        "prefix_sizes": [16, 32],
        "prefix_attempts": attempts,
        "selected_prefix_size": 32 if complete else None,
        "status": "complete" if complete else "failed",
        "error": None,
        "total_packets_sent": 3000,
    }


class ReplayVerificationTests(unittest.TestCase):
    def verify(self, replay_summary, insertions, settings=None):
        reset = insertions > 2
        victim = {
            "valid": reset,
            "outcome": "reset-confirmed" if reset else "no-reset-observed",
            "failures": [] if reset else [NO_RESET],
            "target_stats": {"initializations": insertions, "map_insertions": insertions},
        }
        with tempfile.TemporaryDirectory() as directory:
            work_dir = Path(directory)
            for name, document in (
                ("replay.json", replay_summary),
                ("evidence.json", {}),
                ("ranking.json", {"evaluator_only": {"selected_precision": 0.25}}),
                ("replay-schedule.json", {"packet_sequence": []}),
            ):
                (work_dir / name).write_text(json.dumps(document), encoding="utf-8")
            with patch("run_trial_replay.verify_victim_evidence", return_value=victim):
                return verify_replay(
                    settings or replay_settings(),
                    1,
                    {},
                    work_dir / "replay.json",
                    work_dir / "evidence.json",
                    work_dir,
                )

    def test_a_failed_control_set_is_a_valid_measurement(self):
        # Two attempts that each flush and re-anchor the target once and admit nothing
        report = self.verify(summary([False], [False]), insertions=2)

        self.assertEqual("no-reset", report["outcome"])
        self.assertEqual(0.25, report["ranking_evaluation"]["selected_precision"])

    def test_admissions_need_a_victim_insertion_each(self):
        # The second attempt admits both cycles, so the victim must show 2 + 2 insertions
        self.assertEqual("reset", self.verify(summary([False], [True, True]), 4)["outcome"])
        with self.assertRaisesRegex(run_trial.TrialError, "lacks matching victim evidence"):
            self.verify(summary([False], [True, True]), insertions=3)


class ReplayTrialTests(unittest.TestCase):
    @patch("run_trial.remove_victim_routes", return_value=[])
    @patch("run_trial.check_victim_routes")
    def test_a_pool_without_passed_ranking_runs_fails_before_any_remote_change(
        self, routes, _remove
    ):
        controller = SimpleNamespace(
            hosts={"victim": "victim", "attacker": "attacker"},
            settings={"remote_trial_root": "/tmp/xdp-rss-trials"},
        )
        experiment = {"name": "replay", "experiment": "replay", "settings": replay_settings()}

        with tempfile.TemporaryDirectory() as directory:
            passed, result_dir = run_trial.run_one_trial(
                controller, experiment, "commit", {}, 32, Path(directory), {"other": []}
            )
            manifest = json.loads((result_dir / "manifest.json").read_text())

        self.assertFalse(passed)
        self.assertIn("no passed ranking runs", manifest["error"])
        routes.assert_not_called()

    def test_auto_direction_gives_the_ranker_the_queue_count(self):
        settings = replay_settings()
        settings["replay"] = REPLAY_DEFAULTS | settings["replay"] | {"direction": "auto"}
        settings["network"]["queue_count"] = 4
        commands = []
        controller = SimpleNamespace(
            local=lambda command, *_args, **_kwargs: (
                commands.append(command) or SimpleNamespace(returncode=0)
            )
        )

        with tempfile.TemporaryDirectory() as directory:
            build_schedule(controller, settings, [Path(directory)], Path(directory))

        command = " ".join(commands[0])
        self.assertIn("--direction auto", command)
        self.assertIn("--queue-count 4", command)


if __name__ == "__main__":
    unittest.main()
