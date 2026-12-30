#!/usr/bin/env python3

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from no_key_stage_runner import execute_stage
from trial_remote import TrialError


def configuration():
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
            "interface": "ens1",
            "source_port": 50000,
            "destination_port": 1234,
            "chaff_port": 1235,
            "candidate_network": "10.100.0.0/16",
            "flush_network": "10.192.0.0/11",
        },
        "workflow": {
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


def controller_with_download(document):
    controller = Mock()
    controller.remote_command.return_value = SimpleNamespace(
        returncode=0, stdout="stage output\n", stderr=""
    )

    def download(_role, _remote_path, local_path, _label):
        Path(local_path).write_text(json.dumps(document), encoding="utf-8")

    controller.download.side_effect = download
    return controller


class NoKeyStageRunnerTests(unittest.TestCase):
    def test_archives_logs_and_validates_completed_stage(self):
        controller = controller_with_download(
            {
                "status": "complete",
                "replay_admissions": [True],
            }
        )

        with tempfile.TemporaryDirectory() as directory:
            result_directory = Path(directory)
            records = {}
            execute_stage(
                controller, configuration(), "/tmp/trial", result_directory, "direct", records
            )

            self.assertEqual(
                "stage output\n",
                (result_directory / "direct.stdout.log").read_text(encoding="utf-8"),
            )
            self.assertEqual(["direct-replay.json"], records["direct"]["artifacts"])

    def test_accepts_validated_class_model_stage(self):
        controller = controller_with_download({"status": "validated"})

        with tempfile.TemporaryDirectory() as directory:
            records = {}
            execute_stage(
                controller, configuration(), "/tmp/trial", Path(directory), "class-model", records
            )

        self.assertEqual(3, len(records["class-model"]["artifacts"]))

    def test_transport_timeout_preserves_partial_output_and_artifacts(self):
        controller = controller_with_download({"status": "running"})

        def remote_command(_role, _command, label, **_options):
            if label == "no-key direct":
                raise subprocess.TimeoutExpired(
                    "ssh", 300, output=b"partial\n", stderr=b"delayed\n"
                )
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        controller.remote_command.side_effect = remote_command
        with tempfile.TemporaryDirectory() as directory:
            result_directory = Path(directory)
            records = {}
            with self.assertRaisesRegex(TrialError, "partial output"):
                execute_stage(
                    controller, configuration(), "/tmp/trial", result_directory, "direct", records
                )

            self.assertTrue(records["direct"]["timed_out"])
            self.assertEqual(
                "partial\n", (result_directory / "direct.stdout.log").read_text(encoding="utf-8")
            )
            self.assertTrue((result_directory / "direct-replay.json").is_file())


if __name__ == "__main__":
    unittest.main()
