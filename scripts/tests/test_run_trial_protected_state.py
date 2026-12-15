#!/usr/bin/env python3

import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_trial
from run_trial_protected_state import (
    live_traffic_arguments,
    protpen_table_seed_high,
    protpen_table_settings,
    run_sketch_benchmark,
    verify_contention_benchmark,
    verify_sketch_benchmark,
)
from test_run_trial import defaults


class ProtectedStateCommandTests(unittest.TestCase):
    def test_reproducible_table_seed_derivation(self):
        self.assertEqual(protpen_table_seed_high(0), 0xE220A8397B1DCDAF)

    def test_live_contention_command_uses_interleaved_source_flows(self):
        settings = defaults()
        settings["traffic"]["flow_seed"] = 7
        settings["live_contention"] = {
            "flows": 16,
            "packets": 100000,
        }

        arguments = live_traffic_arguments(
            settings, "/tmp/rss.conf", "/tmp/sender.json", "/local/repository"
        )

        self.assertEqual(
            ["bash", "/local/repository/scripts/remote/run_live_contention.sh"],
            arguments[:2],
        )
        self.assertEqual([16, 6250, 0, "/tmp/rss.conf"], arguments[6:10])
        self.assertEqual([7, "/tmp/sender.json"], arguments[-2:])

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

        report = verify_sketch_benchmark(transcript, settings)
        self.assertTrue(report["valid"])
        self.assertEqual(report["paired_delta_ns"], [12, 13])
        self.assertFalse(
            verify_sketch_benchmark({**transcript, "sketch_rows": 2}, settings)["valid"]
        )
        self.assertFalse(verify_sketch_benchmark({**transcript, "on_ns": [42]}, settings)["valid"])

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

        self.assertTrue(verify_contention_benchmark(transcript, settings)["valid"])
        with_ordinary_drop = {
            **transcript,
            "samples": [
                {**transcript["samples"][0], "passed": 196, "dropped": 4},
                transcript["samples"][1],
            ],
        }
        self.assertEqual(
            verify_contention_benchmark(with_ordinary_drop, settings)["other_drops"],
            [4, 0],
        )

        self.assertFalse(
            verify_contention_benchmark(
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
            report = run_sketch_benchmark(controller, settings, Path(directory))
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
            self.assertEqual(protpen_table_settings(evidence), expected)


if __name__ == "__main__":
    unittest.main()
