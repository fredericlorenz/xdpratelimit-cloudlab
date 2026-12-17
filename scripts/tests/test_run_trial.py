#!/usr/bin/env python3

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import run_trial
from trial_remote import text_sha256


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


class CommandTests(unittest.TestCase):
    def test_no_key_configuration_dispatches_to_no_key_controller(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "no-key.yaml"
            config.write_text("version: 1\noracle: {}\nworkflow: {}\n", encoding="utf-8")

            with patch("run_no_key_trial.main", return_value=0) as no_key_main:
                result = run_trial.main(
                    [
                        "--victim",
                        "victim",
                        "--attacker",
                        "attacker",
                        "--config",
                        str(config),
                        "--allow-dirty",
                        "--plan",
                    ]
                )

        self.assertEqual(0, result)
        no_key_main.assert_called_once_with(
            [
                "--victim",
                "victim",
                "--attacker",
                "attacker",
                "--config",
                str(config),
                "--allow-dirty",
                "--plan",
            ]
        )

    def test_attack_command_contains_static_options(self):
        arguments = run_trial.traffic_arguments(
            defaults(), 123, "/tmp/rss.conf", "/tmp/attack.json", "/local/repository"
        )
        self.assertEqual(
            ["bash", "/local/repository/scripts/remote/run_traffic.sh"],
            arguments[:2],
        )
        self.assertEqual(123, arguments[-5])
        self.assertEqual("steered", arguments[-4])
        self.assertEqual(0, arguments[-2])
        self.assertEqual("/tmp/attack.json", arguments[-1])

    def test_attack_command_appends_non_default_attack_options(self):
        settings = defaults()
        settings["traffic"].update(
            chaff_seed=7, interleave=True, prefill_sources=0, cycles=20, cycle_gap_ms=100
        )
        arguments = run_trial.traffic_arguments(
            settings, 123, "/tmp/rss.conf", "/tmp/attack.json", "/local/repository"
        )
        self.assertEqual(
            ["--interleave", "--flow-seed", 7, "--cycles", 20, "--cycle-gap-ms", 100],
            arguments[arguments.index("/tmp/attack.json") + 1 :],
        )

    def test_dry_run_has_no_summary(self):
        arguments = run_trial.traffic_arguments(
            defaults(), 123, "/tmp/rss.conf", "", "/local/repository", True
        )
        self.assertEqual(1, arguments[-2])
        self.assertEqual("", arguments[-1])

    def test_penalty_sketch_parameters_reach_loader(self):
        settings = defaults()
        settings["limiter"].update(sketch_rows=3, sketch_columns=4096, sketch_seed=123456789)
        controller = SimpleNamespace(
            settings={"remote_repository": "/local/repository"},
            remote_command=Mock(return_value=SimpleNamespace(returncode=0)),
        )
        run_trial.attach_and_export(controller, settings, 123, "/tmp/trials/123", 512)
        loader = controller.remote_command.call_args.args[1]
        self.assertEqual([3, 4096, 123456789, "sketch"], loader[-5:-1])

    def test_prepare_command_passes_expected_nic(self):
        settings = defaults()
        settings["network"]["expected_nic"] = {
            "driver": "ice",
            "model": "E810-XXV",
            "link_speed_mbps": 25000,
        }
        controller = SimpleNamespace(
            settings={"remote_repository": "/local/repository"},
            remote_command=Mock(),
        )

        run_trial.prepare_nodes(controller, settings, "/tmp/trial")

        calls = controller.remote_command.call_args_list
        self.assertEqual("victim", calls[0].args[0])
        self.assertEqual("attacker", calls[1].args[0])
        self.assertEqual(
            ["sudo", "ip", "route", "replace", "blackhole", "10.100.0.0/16"], calls[2].args[1]
        )
        victim_command = calls[0].args[1]
        self.assertNotIn("10.100.0.0/16", victim_command)
        self.assertEqual("name", victim_command[8])
        self.assertEqual(
            ["ice", "E810-XXV", 25000],
            victim_command[11:14],
        )


class CapacityTests(unittest.TestCase):
    def test_local_lru_capacity_uses_possible_cpus(self):
        capacity = run_trial.resolve_capacity(defaults(), 32)
        self.assertEqual(16, capacity["requested_entries_per_lru"])
        self.assertEqual(512, capacity["derived_max_entries"])
        self.assertEqual(64, capacity["effective_active_capacity"])
        self.assertEqual([0, 1, 2, 3], capacity["configured_active_cpus"])

    def test_common_lru_capacity_uses_max_entries(self):
        settings = defaults()
        settings["limiter"]["map_mode"] = "shared-global"
        capacity = run_trial.resolve_capacity(settings, 32)
        self.assertEqual(64, capacity["derived_max_entries"])
        self.assertEqual(64, capacity["effective_active_capacity"])

    def test_local_lru_capacity_rejects_bpf_size_overflow(self):
        settings = defaults()
        settings["limiter"]["entries_per_lru"] = 0xFFFFFFFF
        with self.assertRaisesRegex(run_trial.TrialError, "32-bit limit"):
            run_trial.resolve_capacity(settings, 2)


class CleanupTests(unittest.TestCase):
    def test_cleanup_removes_only_numeric_trial_directory(self):
        controller = SimpleNamespace(
            settings={"remote_trial_root": "/tmp/xdp-rss-trials"},
            remote_command=Mock(),
            log=Mock(),
        )
        run_trial.cleanup_remote_trial(controller, "/tmp/xdp-rss-trials/123")
        self.assertEqual(2, controller.remote_command.call_count)
        self.assertEqual(
            ["rm", "-rf", "--", "/tmp/xdp-rss-trials/123"],
            controller.remote_command.call_args_list[0].args[1],
        )

        with self.assertRaisesRegex(run_trial.TrialError, "refusing to remove"):
            run_trial.cleanup_remote_trial(controller, "/tmp/xdp-rss-trials/not-numeric")

        controller.settings["remote_trial_root"] = "/"
        with self.assertRaisesRegex(run_trial.TrialError, "unsafe remote trial root"):
            run_trial.cleanup_remote_trial(controller, "/123")

        controller.settings["remote_trial_root"] = "/tmp/.."
        with self.assertRaisesRegex(run_trial.TrialError, "unsafe remote trial root"):
            run_trial.cleanup_remote_trial(controller, "/tmp/../123")

    def test_cleanup_transport_failure_does_not_fail_completed_trial(self):
        controller = SimpleNamespace(
            settings={"remote_trial_root": "/tmp/xdp-rss-trials"},
            remote_command=Mock(side_effect=subprocess.TimeoutExpired("ssh", 10)),
            log=Mock(),
        )
        run_trial.cleanup_remote_trial(controller, "/tmp/xdp-rss-trials/123")
        self.assertEqual(2, controller.remote_command.call_count)
        self.assertEqual(2, controller.log.call_count)


class HashTests(unittest.TestCase):
    def test_text_hash_ignores_crlf(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            lf = root / "lf.txt"
            crlf = root / "crlf.txt"
            lf.write_bytes(b"first\nsecond\n")
            crlf.write_bytes(b"first\r\nsecond\r\n")
            self.assertEqual(text_sha256(lf), text_sha256(crlf))

    def test_prediction_rss_config_changes_only_sender_transform(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            actual = root / "rss.conf"
            predicted = root / "rss-prediction.conf"
            actual.write_text("key=01:02\nindir=0,1,2,3\nxfrm=symmetric-or-xor\n")

            run_trial.write_prediction_rss(actual, predicted, "none")

            self.assertEqual(
                "key=01:02\nindir=0,1,2,3\nxfrm=none\n",
                predicted.read_text(),
            )
            self.assertEqual(
                "key=01:02\nindir=0,1,2,3\nxfrm=symmetric-or-xor\n",
                actual.read_text(),
            )


class RemoteControllerTests(unittest.TestCase):
    @patch("run_trial.subprocess.run")
    def test_remote_script_is_sent_as_lf_bytes(self, run):
        run.return_value = SimpleNamespace(args=["ssh"], returncode=0, stdout=b"ok\n", stderr=b"")
        settings = {"ssh_options": [], "command_timeout_seconds": 10}
        with tempfile.TemporaryDirectory() as directory:
            controller = run_trial.RemoteController(
                "victim", "attacker", settings, Path(directory) / "controller.log"
            )
            result = controller.remote("victim", "true\n", "test")

        payload = run.call_args.kwargs["input"]
        self.assertEqual(b"set -euo pipefail\ntrue\n", payload)
        self.assertNotIn(b"\r", payload)
        self.assertEqual("ok\n", result.stdout)


class ResultArchiveTests(unittest.TestCase):
    def test_extras_are_added_without_overwriting_verifier_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            work = root / "work"
            result = root / "results" / "123"
            work.mkdir()
            result.mkdir(parents=True)
            (result / "verification.json").write_text("canonical")
            (work / "verification.json").write_text("stale")
            (work / "rss.conf").write_text("rss")
            run_trial.archive_trial_extras(work, result, {"status": "passed"})
            self.assertEqual("canonical", (result / "verification.json").read_text())
            self.assertEqual("rss", (result / "rss.conf").read_text())
            self.assertIn('"passed"', (result / "manifest.json").read_text())


class RouteLifecycleTests(unittest.TestCase):
    @patch("run_trial.remove_victim_routes", return_value=["route removal failed"])
    @patch("run_trial.prepare_nodes", side_effect=run_trial.TrialError("attacker setup failed"))
    @patch("run_trial.require_no_leftover_netem")
    @patch("run_trial.check_victim_routes")
    def test_failed_setup_attempts_route_cleanup_and_records_error(
        self, check_routes, _netem, prepare, remove_routes
    ):
        settings = defaults()
        controller = SimpleNamespace(
            hosts={"victim": "victim", "attacker": "attacker"},
            settings={"remote_trial_root": "/tmp/xdp-rss-trials"},
        )

        with tempfile.TemporaryDirectory() as directory:
            passed, result_dir = run_trial.run_one_trial(
                controller,
                {"name": "failed-setup", "settings": settings},
                "commit",
                {},
                32,
                Path(directory),
            )
            manifest = json.loads((result_dir / "manifest.json").read_text())

        self.assertFalse(passed)
        self.assertEqual("failed", manifest["status"])
        self.assertEqual(["route removal failed"], manifest["cleanup_errors"])
        check_routes.assert_called_once_with(controller, ["10.100.0.0/16"])
        prepare.assert_called_once()
        remove_routes.assert_called_once_with(controller, ["10.100.0.0/16"])

    @patch("run_trial.remove_victim_routes")
    @patch("run_trial.control_netem")
    @patch("run_trial.attach_and_export", side_effect=run_trial.TrialError("attach failed"))
    @patch("run_trial.prepare_nodes")
    @patch("run_trial.require_no_leftover_netem")
    @patch("run_trial.check_victim_routes")
    def test_started_netem_is_restored_in_reverse_order_before_routes(
        self, _check_routes, _leftover, _prepare, _attach, netem, remove_routes
    ):
        events = []

        def record_netem(_controller, _settings, _remote_dir, point, action, **_options):
            events.append((point, action))
            return SimpleNamespace(returncode=0)

        def record_routes(*_arguments):
            events.append(("routes", "remove"))
            return []

        netem.side_effect = record_netem
        remove_routes.side_effect = record_routes
        settings = defaults()
        settings["network"]["netem"] = {
            "victim": {"delay_ms": 17, "jitter_us": 425, "limit_packets": 100_000},
            "attacker": {"delay_ms": 17, "jitter_us": 425, "limit_packets": 100_000},
        }
        controller = SimpleNamespace(
            hosts={"victim": "victim", "attacker": "attacker"},
            settings={"remote_trial_root": "/tmp/xdp-rss-trials"},
        )

        with tempfile.TemporaryDirectory() as directory:
            passed, _ = run_trial.run_one_trial(
                controller,
                {"name": "netem", "settings": settings},
                "commit",
                {},
                32,
                Path(directory),
            )

        self.assertFalse(passed)
        self.assertEqual(
            [
                ("victim", "start"),
                ("attacker", "start"),
                ("attacker", "stop"),
                ("victim", "stop"),
                ("routes", "remove"),
            ],
            events,
        )


class SenderCleanupTests(unittest.TestCase):
    def cleanup(self, stop_returncode):
        events = []

        def record_senders(*_arguments):
            events.append("senders")
            return SimpleNamespace(returncode=stop_returncode)

        def record_netem(*_arguments, **_options):
            events.append("netem")
            return SimpleNamespace(returncode=0)

        def record_routes(*_arguments):
            events.append("routes")
            return []

        settings = defaults()
        settings["network"]["netem"] = {
            "victim": {"delay_ms": 34, "jitter_us": 600, "limit_packets": 100_000}
        }
        acquired = {"routes", "netem-victim", "senders"}
        with (
            patch("run_trial.stop_trial_senders", side_effect=record_senders),
            patch("run_trial.control_netem", side_effect=record_netem),
            patch("run_trial.remove_victim_routes", side_effect=record_routes),
            patch("run_trial.time.sleep") as sleep,
        ):
            errors = run_trial.cleanup_trial(Mock(), settings, 1, "/tmp/trials/1", acquired)
        return errors, events, sleep

    def test_routes_are_removed_only_after_senders_stop_and_chaff_drains(self):
        errors, events, sleep = self.cleanup(0)

        self.assertEqual([], errors)
        self.assertEqual(["senders", "netem", "routes"], events)
        sleep.assert_called_once_with(1.034)

    def test_routes_stay_installed_when_senders_may_still_run(self):
        errors, events, sleep = self.cleanup(1)

        self.assertEqual(["senders", "netem"], events)
        self.assertIn("left victim blackhole routes installed", errors[-1])
        sleep.assert_not_called()


class IncompleteRunTests(unittest.TestCase):
    def run_failing_trial(self, error):
        controller = SimpleNamespace(
            hosts={"victim": "victim", "attacker": "attacker"},
            settings={"remote_trial_root": "/tmp/xdp-rss-trials"},
        )
        with (
            tempfile.TemporaryDirectory() as directory,
            patch("run_trial.check_victim_routes"),
            patch("run_trial.require_no_leftover_netem"),
            patch("run_trial.prepare_nodes", side_effect=error),
            patch("run_trial.remove_victim_routes", return_value=[]) as remove_routes,
        ):
            interrupted = False
            try:
                run_trial.run_one_trial(
                    controller,
                    {"name": "incomplete", "settings": defaults()},
                    "commit",
                    {},
                    32,
                    Path(directory),
                )
            except KeyboardInterrupt:
                interrupted = True

            result_dir = next(Path(directory).iterdir())
            manifest = json.loads((result_dir / "manifest.json").read_text())
        remove_routes.assert_called_once()
        return interrupted, manifest

    def test_interrupted_trial_is_cleaned_up_and_archived_before_stopping(self):
        interrupted, manifest = self.run_failing_trial(KeyboardInterrupt)

        self.assertTrue(interrupted)
        self.assertEqual("interrupted", manifest["status"])

    def test_unexpected_error_is_archived_as_failure(self):
        interrupted, manifest = self.run_failing_trial(KeyError("dst"))

        self.assertFalse(interrupted)
        self.assertEqual("failed", manifest["status"])
        self.assertIn("KeyError", manifest["error"])

    def run_session(self, outcomes):
        experiments = [
            {"name": f"trial-{index}", "experiment": f"trial-{index}", "settings": {}}
            for index in range(len(outcomes))
        ]
        calls = iter(outcomes)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = root / "config.yaml"
            config.write_text("version: 1\n", encoding="utf-8")
            controller_settings = {
                "results_directory": str(root / "results"),
                "continue_on_failure": True,
            }

            def run_one(_controller, experiment, *_arguments):
                outcome = next(calls)
                if isinstance(outcome, BaseException):
                    raise outcome
                result_dir = root / "results" / experiment["name"]
                result_dir.mkdir(parents=True)
                (result_dir / "manifest.json").write_text(json.dumps(outcome[1]))
                return outcome[0], result_dir

            loaded = (controller_settings, experiments)
            with (
                patch("run_trial.load_configuration", return_value=loaded),
                patch("run_trial.RemoteController"),
                patch("run_trial.verify_remote_sync", return_value=("commit", {}, 4)),
                patch("run_trial.run_one_trial", side_effect=run_one),
                patch("sys.stdout"),
                self.assertRaises(SystemExit),
            ):
                run_trial.main(["--victim", "v", "--attacker", "a", "--config", str(config)])
            session = next((root / "results").glob("session-*.json"))
            return json.loads(session.read_text())

    def test_cleanup_failure_stops_the_session_despite_continue_on_failure(self):
        session = self.run_session(
            [
                (False, {"status": "failed", "cleanup_errors": ["restore victim qdisc"]}),
                (True, {"status": "passed"}),
            ]
        )

        self.assertEqual("stopped-after-cleanup-failure", session["status"])
        self.assertEqual(["restore victim qdisc"], session["experiments"][0]["cleanup_errors"])
        self.assertEqual(1, len(session["experiments"]))

    def test_interrupted_session_still_records_completed_trials(self):
        session = self.run_session([(True, {"status": "passed"}), KeyboardInterrupt()])

        self.assertEqual("interrupted", session["status"])
        self.assertEqual(["trial-0"], [record["name"] for record in session["experiments"]])


if __name__ == "__main__":
    unittest.main()
