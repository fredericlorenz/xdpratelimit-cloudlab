#!/usr/bin/env python3

import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from run_no_key_trial import cleanup_trial, plan, run_session, run_trial, trial_settings


def configuration():
    return {
        "controller": {
            "remote_repository": "/local/repository",
            "remote_trial_root": "/tmp/xdp-no-key-trials",
            "command_timeout_seconds": 300,
        },
        "network": {
            "victim_experiment_ip": "10.77.0.1",
            "attacker_experiment_ip": "10.77.0.2",
            "queue_count": 4,
            "allow_queue_reconfiguration": True,
            "irq_affinity": {"enabled": True, "cpus": [0, 1, 2, 3]},
            "blackhole_routes": ["10.100.0.0/16", "10.192.0.0/11"],
        },
        "rss": {"input_transform": "symmetric-or-xor", "apply_equal": True, "key": "nic"},
        "limiter": {
            "rate_pps": 1,
            "burst": 1,
            "entries_per_lru": 16,
            "key": "source",
            "map_mode": "shared-local",
            "target_source": "10.77.0.2",
        },
        "oracle": {
            "interface": "ens1",
            "source_port": 50000,
            "destination_port": 1234,
            "chaff_port": 1235,
            "candidate_network": "10.100.0.0/16",
            "flush_network": "10.192.0.0/11",
        },
        "workflow": {
            "mode": "direct",
            "quiet_ms": 2000,
            "max_quiet_ms": 30_000,
            "rounds": 3,
            "max_burst": 8,
            "initial_keys": 64,
            "max_keys": 512,
            "chaff_packets_per_key": 2,
            "profile_cycles": 3,
            "replay_cycles": 5,
            "max_online_packets": 4_000_000,
            "seed": 707,
        },
    }


class NoKeyControllerTests(unittest.TestCase):
    def test_plan_keeps_rss_configuration_from_attacker_stages(self):
        document = plan(configuration())

        self.assertEqual(["profile", "direct"], list(document["attacker_stages"]))
        self.assertFalse(document["rss_config_sent_to_attacker"])
        self.assertNotIn("rss.conf", json.dumps(document))

    def test_seeded_rss_key_follows_the_workflow_seed(self):
        config = configuration()
        self.assertNotIn("key_seed", trial_settings(config)["rss"])

        config["rss"]["key"] = "seeded"
        self.assertEqual(707, trial_settings(config)["rss"]["key_seed"])

    @patch("run_no_key_trial.cleanup_remote_trial")
    @patch(
        "run_no_key_trial.workflow_outcome",
        return_value={"kind": "direct-replay", "outcome": "completed"},
    )
    @patch(
        "run_no_key_trial.verify_victim_evidence",
        return_value={"valid": True, "outcome": "reset-confirmed", "failures": []},
    )
    @patch("run_no_key_trial.capture_evidence")
    @patch("run_no_key_trial.attach_and_export")
    @patch("run_no_key_trial.prepare_nodes")
    @patch("run_no_key_trial.check_victim_routes")
    def test_completed_trial_verifies_evidence_and_cleans_up(
        self, _routes, _prepare, _attach, _capture, _verify, _outcome, cleanup
    ):
        controller = Mock()
        controller.settings = configuration()["controller"]
        controller.remote.return_value = SimpleNamespace(returncode=0, stdout="", stderr="")
        controller.remote_command.return_value = SimpleNamespace(returncode=0, stdout="", stderr="")

        def download(_role, remote_path, local_path, _label):
            name = Path(remote_path).name
            documents = {
                "oracle-profile.json": {
                    "status": "complete",
                    "eviction_discovery": {"status": "complete"},
                },
                "working-set.json": {"schema_version": 1},
                "direct-replay.json": {
                    "status": "complete",
                    "replay_admissions": [True],
                },
                "evidence.json": {"schema_version": 2},
            }
            target = Path(local_path)
            if name in documents:
                target.write_text(json.dumps(documents[name]), encoding="utf-8")
            else:
                target.write_text("diagnostic\n", encoding="utf-8")

        controller.download.side_effect = download
        with (
            tempfile.TemporaryDirectory() as directory,
            patch("run_no_key_trial.time.time_ns", return_value=123),
            patch("run_no_key_trial.time.sleep"),
        ):
            result_directory = Path(directory)
            passed = run_trial(
                configuration(),
                controller,
                {"possible_cpus": 4, "commit": "abc", "sha256": {}},
                result_directory,
            )
            manifest = json.loads((result_directory / "manifest.json").read_text(encoding="utf-8"))

        self.assertTrue(passed)
        self.assertEqual("passed", manifest["status"])
        self.assertEqual("reset-confirmed", manifest["victim_verification"]["outcome"])
        # The placeholder rss.conf fails ground truth without failing the trial
        self.assertIn("ground_truth_error", manifest)
        cleanup.assert_called_once()

    @patch("run_no_key_trial.remove_victim_routes", return_value=[])
    @patch("run_no_key_trial.time.sleep")
    @patch("run_no_key_trial.stop_trial_senders")
    def test_routes_stay_until_trial_senders_are_stopped(self, stop, sleep, remove):
        config = configuration()
        state = {
            "routes_owned": True,
            "attached": False,
            "echo_started": False,
            "senders_possible": True,
            "netem_points": [],
        }

        stop.return_value = SimpleNamespace(returncode=1)
        errors = cleanup_trial(Mock(), config, trial_settings(config), "/tmp/trials/1", state)
        self.assertIn("left victim blackhole routes installed", errors[-1])
        remove.assert_not_called()

        stop.return_value = SimpleNamespace(returncode=0)
        errors = cleanup_trial(Mock(), config, trial_settings(config), "/tmp/trials/1", state)
        self.assertEqual([], errors)
        sleep.assert_called_once_with(1.0)
        remove.assert_called_once()

    @patch("run_no_key_trial.remove_victim_routes")
    @patch("run_no_key_trial.time.sleep")
    @patch("run_no_key_trial.control_netem")
    @patch("run_no_key_trial.stop_trial_senders", return_value=SimpleNamespace(returncode=0))
    def test_cleanup_restores_netem_in_reverse_before_routes(self, _stop, netem, _sleep, remove):
        calls = []
        netem.side_effect = lambda *args, **_kwargs: (
            calls.append(args[3]) or SimpleNamespace(returncode=0)
        )
        remove.side_effect = lambda *_args: calls.append("routes") or []
        config = configuration()
        state = {
            "routes_owned": True,
            "attached": False,
            "echo_started": False,
            "senders_possible": True,
            "netem_points": ["victim", "attacker_ingress"],
        }

        errors = cleanup_trial(Mock(), config, trial_settings(config), "/tmp/trials/1", state)
        self.assertEqual([], errors)
        self.assertEqual(["attacker_ingress", "victim", "routes"], calls)

    @patch("run_no_key_trial.report_trial")
    @patch("run_no_key_trial.run_seed")
    def test_session_stops_after_a_cleanup_failure(self, run_seed, report):
        run_seed.side_effect = lambda _args, run: Path(
            f"seed-{run['settings']['workflow']['seed']}"
        )
        report.side_effect = [
            {"status": "passed"},
            {"status": "failed", "cleanup_errors": ["remove route 10.100.0.0/16"]},
        ]
        runs = [
            {"arm": "direct", "settings": {"workflow": {"seed": seed}}} for seed in (707, 708, 709)
        ]

        with tempfile.TemporaryDirectory() as directory:
            passed = run_session(None, runs, Path(directory))
            session = json.loads(next(Path(directory).glob("session-*.json")).read_text())

        self.assertFalse(passed)
        self.assertEqual(2, run_seed.call_count)
        self.assertEqual("stopped-after-cleanup-failure", session["status"])
        self.assertEqual([707, 708], [trial["seed"] for trial in session["trials"]])


if __name__ == "__main__":
    unittest.main()
