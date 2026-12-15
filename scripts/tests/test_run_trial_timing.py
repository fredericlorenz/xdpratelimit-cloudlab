#!/usr/bin/env python3

import json
import re
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_trial
from run_trial_timing import idle_state_report, timing_arguments
from test_run_trial import defaults


def timing_defaults():
    settings = defaults()
    del settings["verification"]
    for key in ("warmup_packets", "retry_packets", "deadline_ms", "chaff"):
        del settings["traffic"][key]
    settings["limiter"]["target_source"] = "10.77.0.254"
    settings["traffic"].update(keys=1, packets_per_key=16, packet_size=64)
    settings["timing"] = {
        "trials": 64,
        "timeout_ms": 120,
        "anchor_timeout_ms": 120,
        "interval_ms": 5,
        "burst_destination_port": 1235,
        "seed": 805,
        "permutations": 100,
        "alpha": 0.01,
        "min_auc": 0.65,
        "expect_effect": False,
        "fresh_keys": True,
        "paired_trials": False,
        "blind_candidates": True,
        "order_seed": 12,
        "prefill_keys": 640,
        "rtt_source": "kernel",
        "probe_placement": "middle",
        "passes": 2,
        "adjacent_passes": True,
        "loaded_probes": 1,
    }
    return settings


class TimingCommandTests(unittest.TestCase):
    def test_arguments_reach_the_matching_script_variables(self):
        script = (run_trial.REPOSITORY_ROOT / "scripts/remote/run_timing.sh").read_text(
            encoding="utf-8"
        )
        positions = {
            int(short or braced): name
            for name, short, braced in re.findall(
                r"^(\w+)=\$(?:(\d)|\{(\d+)\})$", script, re.MULTILINE
            )
        }

        arguments = timing_arguments(
            timing_defaults(), "/tmp/rss.conf", "/tmp/timing.json", "/local/repository"
        )

        self.assertEqual(["bash", "/local/repository/scripts/remote/run_timing.sh"], arguments[:2])
        self.assertEqual(list(range(1, len(arguments) - 1)), sorted(positions))

        values = {positions[number]: value for number, value in enumerate(arguments[2:], 1)}
        expected = {
            "packet_size": 64,
            "target_queue": "",
            "burst_destination_port": 1235,
            "blind_candidates": 1,
            "order_seed": 12,
            "prefill_keys": 640,
            "passes": 2,
            "adjacent_passes": 1,
            "dry_run": 0,
            "summary": "/tmp/timing.json",
        }
        self.assertEqual(expected, {name: values[name] for name in expected})


def snapshot(usage):
    """A victim snapshot of CPU 0 with C3 disabled and both states at the given usage."""
    states = [
        {"cpu": 0, "state": "state3", "name": "C3", "disabled": True, "usage": usage, "time_us": 0},
        {
            "cpu": 0,
            "state": "state4",
            "name": "C6",
            "disabled": False,
            "usage": usage,
            "time_us": 9,
        },
    ]
    return json.dumps({"interface": "eth1", "rx_queue_packets": {}, "idle_states": states})


class IdleStateTests(unittest.TestCase):
    def test_a_disabled_idle_state_must_not_be_entered_during_the_run(self):
        settings = timing_defaults()
        settings["timing"]["disabled_idle_states"] = ["C3"]
        with tempfile.TemporaryDirectory() as directory:
            work_dir = Path(directory)
            (work_dir / "victim-snapshot-before.json").write_text(snapshot(5))
            (work_dir / "victim-snapshot-after.json").write_text(snapshot(5))
            report = idle_state_report(settings, work_dir)
            self.assertEqual([0, 0], [state["usage"] for state in report])

            (work_dir / "victim-snapshot-after.json").write_text(snapshot(7))
            with self.assertRaisesRegex(run_trial.TrialError, "disabled idle state C3"):
                idle_state_report(settings, work_dir)


class TimingTrialTests(unittest.TestCase):
    @patch("run_trial.cleanup_remote_trial")
    @patch("run_trial.time.sleep")
    @patch("run_trial.remove_victim_routes", return_value=[])
    @patch("run_trial.stop_trial_senders", return_value=SimpleNamespace(returncode=0))
    @patch("run_trial.detach", return_value=SimpleNamespace(returncode=0))
    @patch("run_trial.verify_timing_trial")
    @patch("run_trial.check_attack_evidence")
    @patch("run_trial.execute_timing", return_value=(Path("timing.json"), Path("evidence.json")))
    @patch("run_trial.require_victim_blackholes")
    @patch("run_trial.transfer_setup_files", return_value="/tmp/rss.conf")
    @patch("run_trial.control_echo_endpoint", return_value=SimpleNamespace(returncode=0))
    @patch("run_trial.attach_and_export")
    @patch("run_trial.control_idle_states", return_value=SimpleNamespace(returncode=0))
    @patch("run_trial.prepare_nodes")
    @patch("run_trial.require_no_leftover_netem")
    @patch("run_trial.check_victim_routes")
    def test_timing_trial_runs_behind_the_echo_endpoint_and_records_both_reports(
        self,
        _routes,
        _netem,
        _prepare,
        _idle,
        _attach,
        echo,
        _transfer,
        _blackholes,
        execute,
        check,
        verify,
        *_cleanup,
    ):
        verify.return_value = {
            "placement_verification": {"valid": True},
            "timing_analysis": {"effect_detected": False},
        }
        controller = SimpleNamespace(
            hosts={"victim": "victim", "attacker": "attacker"},
            settings={"remote_trial_root": "/tmp/xdp-rss-trials"},
        )

        with tempfile.TemporaryDirectory() as directory:
            passed, result_dir = run_trial.run_one_trial(
                controller,
                {"name": "timing", "settings": timing_defaults()},
                "commit",
                {},
                32,
                Path(directory),
            )
            manifest = json.loads((result_dir / "manifest.json").read_text())

        self.assertTrue(passed)
        self.assertEqual(["start", "stop"], [call.args[4] for call in echo.call_args_list])
        execute.assert_called_once()
        check.assert_called_once()
        self.assertTrue(manifest["placement_verification"]["valid"])
        self.assertFalse(manifest["timing_analysis"]["effect_detected"])

    @patch("run_trial.cleanup_remote_trial")
    @patch("run_trial.time.sleep")
    @patch("run_trial.remove_victim_routes", return_value=[])
    @patch("run_trial.stop_trial_senders", return_value=SimpleNamespace(returncode=0))
    @patch("run_trial.detach")
    @patch("run_trial.verify_timing_trial", return_value={})
    @patch("run_trial.check_attack_evidence")
    @patch("run_trial.execute_timing", return_value=(Path("timing.json"), None))
    @patch("run_trial.require_victim_blackholes")
    @patch("run_trial.transfer_setup_files", return_value="/tmp/rss.conf")
    @patch("run_trial.control_echo_endpoint", return_value=SimpleNamespace(returncode=0))
    @patch("run_trial.attach_and_export")
    @patch("run_trial.control_idle_states", return_value=SimpleNamespace(returncode=0))
    @patch("run_trial.prepare_nodes")
    @patch("run_trial.require_no_leftover_netem")
    @patch("run_trial.check_victim_routes")
    def test_control_without_xdp_skips_the_limiter_and_restores_idle_states(
        self,
        _routes,
        _netem,
        _prepare,
        idle,
        _attach,
        _echo,
        _transfer,
        _blackholes,
        _execute,
        check,
        _verify,
        detach,
        *_cleanup,
    ):
        settings = timing_defaults()
        settings["timing"].update(attach_limiter=False, disabled_idle_states=["C3", "C6"])
        controller = SimpleNamespace(
            hosts={"victim": "victim", "attacker": "attacker"},
            settings={"remote_trial_root": "/tmp/xdp-rss-trials"},
        )

        with tempfile.TemporaryDirectory() as directory:
            passed, _ = run_trial.run_one_trial(
                controller,
                {"name": "no-xdp", "settings": settings},
                "commit",
                {},
                32,
                Path(directory),
            )

        self.assertTrue(passed)
        self.assertEqual(["start", "stop"], [call.args[3] for call in idle.call_args_list])
        check.assert_not_called()
        detach.assert_not_called()


if __name__ == "__main__":
    unittest.main()
