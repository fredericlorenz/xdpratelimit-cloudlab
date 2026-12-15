#!/usr/bin/env python3

import json
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import run_trial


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
    def test_reproducible_table_seed_derivation(self):
        self.assertEqual(run_trial.protpen_table_seed_high(0), 0xE220A8397B1DCDAF)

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

    def test_dry_run_has_no_summary(self):
        arguments = run_trial.traffic_arguments(
            defaults(), 123, "/tmp/rss.conf", "", "/local/repository", True
        )
        self.assertEqual(1, arguments[-2])
        self.assertEqual("", arguments[-1])

    def test_live_contention_command_uses_interleaved_source_flows(self):
        settings = defaults()
        settings["traffic"]["flow_seed"] = 7
        settings["live_contention"] = {
            "flows": 16,
            "packets": 100000,
        }

        arguments = run_trial.live_traffic_arguments(
            settings, "/tmp/rss.conf", "/tmp/sender.json", "/local/repository"
        )

        self.assertEqual(
            ["bash", "/local/repository/scripts/remote/run_live_contention.sh"],
            arguments[:2],
        )
        self.assertEqual([16, 6250, 0, "/tmp/rss.conf"], arguments[6:10])
        self.assertEqual([7, "/tmp/sender.json"], arguments[-2:])

    def test_sender_validation_is_passed_to_loader_and_endpoint(self):
        settings = defaults()
        settings["limiter"].update(
            validate_senders=True,
            validation_pps=80,
            validation_burst=12,
            validation_lifetime_seconds=3,
        )
        controller = SimpleNamespace(
            settings={"remote_repository": "/local/repository"},
            remote_command=Mock(return_value=SimpleNamespace(returncode=0)),
        )
        run_trial.attach_and_export(controller, settings, 123, "/tmp/trials/123", 512)
        loader = controller.remote_command.call_args.args[1]
        self.assertEqual([1, 1234, 80, 12], loader[-11:-7])
        self.assertEqual([0, 4, ""], loader[-7:-4])
        self.assertEqual([0, 4096, "", "table"], loader[-4:])
        run_trial.control_echo_endpoint(controller, settings, 123, "/tmp/trials/123", "start")
        endpoint = controller.remote_command.call_args.args[1]
        self.assertEqual(["/sys/fs/bpf/rl_auth_123", 3], endpoint[-2:])
        settings["limiter"]["validate_senders"] = False
        run_trial.control_echo_endpoint(controller, settings, 123, "/tmp/trials/123", "start")
        endpoint = controller.remote_command.call_args.args[1]
        self.assertEqual(
            [
                "bash",
                "/local/repository/scripts/remote/echo_endpoint.sh",
                "start",
                "/local/repository",
                "/tmp/trials/123",
                "10.77.0.1",
                1234,
            ],
            endpoint,
        )
        run_trial.validate_sender(controller, settings)
        client = controller.remote_command.call_args.args[1]
        self.assertEqual(["--port", 1234], client[-2:])

    def test_penalty_sketch_parameters_reach_loader(self):
        settings = defaults()
        settings["limiter"].update(sketch_rows=3, sketch_columns=4096, sketch_seed=123456789)
        controller = SimpleNamespace(
            settings={"remote_repository": "/local/repository"},
            remote_command=Mock(return_value=SimpleNamespace(returncode=0)),
        )
        run_trial.attach_and_export(controller, settings, 123, "/tmp/trials/123", 512)
        loader = controller.remote_command.call_args.args[1]
        self.assertEqual([3, 4096, 123456789, "sketch"], loader[-4:])

    def test_sketch_benchmark_checks_paired_samples_and_dimensions(self):
        settings = defaults()
        settings["limiter"].update(sketch_rows=3, sketch_columns=4096)
        settings["benchmark"] = {"kind": "sketch-hot-path", "repeat": 100000, "rounds": 2}
        transcript = {
            "method": "BPF_PROG_TEST_RUN",
            "path": "existing-source",
            "feature": "penalty-sketch",
            "map_mode": "shared-local",
            "repeat": 100000,
            "rounds": 2,
            "sketch_rows": 3,
            "sketch_columns": 4096,
            "sketch_seed": 1,
            "off_ns": [30, 31],
            "on_ns": [42, 44],
        }
        report = run_trial.verify_sketch_benchmark(transcript, settings)
        self.assertTrue(report["valid"])
        self.assertEqual(report["paired_delta_ns"], [12, 13])
        self.assertFalse(
            run_trial.verify_sketch_benchmark({**transcript, "sketch_rows": 2}, settings)["valid"]
        )
        self.assertFalse(
            run_trial.verify_sketch_benchmark({**transcript, "on_ns": [42]}, settings)["valid"]
        )

    def test_contention_benchmark_requires_complete_packet_accounting(self):
        settings = defaults()
        settings["limiter"].update(sketch_rows=3, sketch_columns=4096)
        settings["benchmark"] = {
            "kind": "sketch-contention",
            "threads": 2,
            "repeat": 100,
            "rounds": 1,
            "source_mode": "shared",
        }
        sample = {
            "rx": 200,
            "passed": 200,
            "dropped": 0,
            "busy": 0,
            "contention": 0,
            "rate": 0,
            "fail": 0,
            "wall_ns": 1000,
        }
        transcript = {
            "method": "BPF_PROG_TEST_RUN",
            "path": "concurrent-existing-source",
            "feature": "penalty-sketch",
            "threads": 2,
            "repeat": 100,
            "rounds": 1,
            "sketch_rows": 3,
            "sketch_columns": 4096,
            "source_mode": "shared",
            "samples": [
                {**sample, "enabled": False},
                {**sample, "enabled": True, "busy": 3, "passed": 197, "dropped": 3},
            ],
        }
        self.assertTrue(run_trial.verify_contention_benchmark(transcript, settings)["valid"])
        with_ordinary_drop = {
            **transcript,
            "samples": [
                {**transcript["samples"][0], "passed": 196, "dropped": 4},
                transcript["samples"][1],
            ],
        }
        self.assertEqual(
            run_trial.verify_contention_benchmark(with_ordinary_drop, settings)["other_drops"],
            [4, 0],
        )
        self.assertFalse(
            run_trial.verify_contention_benchmark(
                {
                    **transcript,
                    "samples": [transcript["samples"][0], {**transcript["samples"][1], "rx": 199}],
                },
                settings,
            )["valid"]
        )

    def test_sketch_benchmark_uses_victim_and_archives_raw_output(self):
        settings = defaults()
        settings["limiter"].update(sketch_rows=3, sketch_columns=4096)
        settings["benchmark"] = {"kind": "sketch-hot-path", "repeat": 100000, "rounds": 1}
        transcript = {
            "method": "BPF_PROG_TEST_RUN",
            "path": "existing-source",
            "feature": "penalty-sketch",
            "map_mode": "shared-local",
            "repeat": 100000,
            "rounds": 1,
            "sketch_rows": 3,
            "sketch_columns": 4096,
            "sketch_seed": 1,
            "off_ns": [30],
            "on_ns": [42],
        }
        controller = SimpleNamespace(
            settings={"remote_repository": "/local/repository"},
            remote_command=Mock(
                side_effect=[
                    SimpleNamespace(returncode=0),
                    SimpleNamespace(stdout=json.dumps(transcript)),
                ]
            ),
        )
        with tempfile.TemporaryDirectory() as directory:
            report = run_trial.run_sketch_benchmark(controller, settings, Path(directory))
            self.assertTrue(report["valid"])
            self.assertEqual(
                json.loads((Path(directory) / "benchmark.json").read_text()), transcript
            )
        command = controller.remote_command.call_args_list[-1].args[1]
        self.assertEqual([100000, 1, 3, 4096], command[-4:])

    def test_sketch_benchmark_trial_archives_without_attaching_xdp(self):
        root = Path(__file__).resolve().parents[2]
        _, trials = run_trial.load_configuration(
            root / "configs/cloudlab/mlx5/mitigations/penalty-sketch-hot-path.yaml"
        )
        experiment = trials[0]
        settings = experiment["settings"]
        transcript = {
            "method": "BPF_PROG_TEST_RUN",
            "path": "existing-source",
            "feature": "penalty-sketch",
            "map_mode": "shared-local",
            "repeat": 100000,
            "rounds": 20,
            "sketch_rows": 1,
            "sketch_columns": 4096,
            "sketch_seed": 1,
            "off_ns": [30] * 20,
            "on_ns": [42] * 20,
        }

        def remote(role, command, label, **_):
            return SimpleNamespace(
                returncode=0,
                stdout=json.dumps(transcript) if label == "measure penalty-sketch hot path" else "",
            )

        controller = SimpleNamespace(
            settings={
                "remote_repository": "/local/repository",
                "remote_trial_root": "/tmp/xdp-rss-trials",
            },
            hosts={"victim": "victim", "attacker": "attacker"},
            remote_command=Mock(side_effect=remote),
        )
        with tempfile.TemporaryDirectory() as directory:
            passed, result_dir = run_trial.run_one_trial(
                controller, experiment, "commit", {}, 4, Path(directory)
            )
            self.assertTrue(passed)
            self.assertTrue((result_dir / "benchmark.json").is_file())
            self.assertEqual(
                json.loads((result_dir / "manifest.json").read_text())["status"], "passed"
            )
        labels = [call.args[2] for call in controller.remote_command.call_args_list]
        self.assertNotIn("attach limiter and export RSS", labels)

    def test_protpen_table_evidence_decodes_dict_and_raw_values(self):
        expected = {"buckets": 1024, "ways": 4, "seed": 17, "seed_high": 23}
        for value in (expected, list(struct.pack("=IIQQ", 1024, 4, 17, 23))):
            evidence = {
                "maps": {
                    "rl_protpen_tcfg": {
                        "entries": [{"key": 0, "value": value}],
                    }
                }
            }
            self.assertEqual(run_trial.protpen_table_settings(evidence), expected)

    def test_validation_command_uses_configured_sources_and_mode(self):
        settings = defaults()
        settings["limiter"]["validation_lifetime_seconds"] = 2
        settings["validation"] = {
            "mode": "replay",
            "sources": ["10.77.0.2", "10.77.0.3"],
            "pace_ms": 25,
        }

        command = run_trial.validation_arguments(settings, 123, "/local/repository")

        self.assertIn("replay", command)
        self.assertEqual(2, command.count("--source"))
        self.assertEqual("123", str(command[command.index("--trial-id") + 1]))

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
            self.assertEqual(run_trial.text_sha256(lf), run_trial.text_sha256(crlf))

    def test_sender_validation_evidence_supports_btf_and_raw_values(self):
        self.assertTrue(
            run_trial.auth_enabled(
                {"maps": {"rl_auth_cfg": {"entries": [{"value": {"enabled": 1}}]}}}
            )
        )
        self.assertTrue(
            run_trial.auth_enabled(
                {"maps": {"rl_auth_cfg": {"entries": [{"value": [*([0] * 22), 1, 0]}]}}}
            )
        )
        self.assertFalse(run_trial.auth_enabled({"maps": {}}))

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
    @patch("run_trial.check_victim_routes")
    def test_failed_setup_attempts_route_cleanup_and_records_error(
        self, check_routes, prepare, remove_routes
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


if __name__ == "__main__":
    unittest.main()
