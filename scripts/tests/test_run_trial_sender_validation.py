#!/usr/bin/env python3

import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_trial
from run_trial_sender_validation import (
    auth_enabled,
    control_echo_endpoint,
    validate_sender,
    validation_arguments,
)
from test_run_trial import defaults


class SenderValidationCommandTests(unittest.TestCase):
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
        self.assertEqual([1, 1234, 80, 12], loader[-13:-9])
        self.assertEqual([0, 4, ""], loader[-9:-6])
        self.assertEqual([0, 4096, "", "table", 1, ""], loader[-6:])

        control_echo_endpoint(controller, settings, 123, "/tmp/trials/123", "start")
        endpoint = controller.remote_command.call_args.args[1]
        self.assertEqual(["/sys/fs/bpf/rl_auth_123", 3], endpoint[-2:])

        settings["limiter"]["validate_senders"] = False
        control_echo_endpoint(controller, settings, 123, "/tmp/trials/123", "start")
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

        validate_sender(controller, settings)
        client = controller.remote_command.call_args.args[1]
        self.assertEqual(["--port", 1234], client[-2:])

    def test_validation_command_uses_configured_sources_and_mode(self):
        settings = defaults()
        settings["limiter"]["validation_lifetime_seconds"] = 2
        settings["validation"] = {
            "mode": "replay",
            "sources": ["10.77.0.2", "10.77.0.3"],
            "pace_ms": 25,
        }

        command = validation_arguments(settings, 123, "/local/repository")

        self.assertIn("replay", command)
        self.assertEqual(2, command.count("--source"))
        self.assertEqual("123", str(command[command.index("--trial-id") + 1]))

    def test_sender_validation_evidence_supports_btf_and_raw_values(self):
        self.assertTrue(
            auth_enabled({"maps": {"rl_auth_cfg": {"entries": [{"value": {"enabled": 1}}]}}})
        )
        self.assertTrue(
            auth_enabled({"maps": {"rl_auth_cfg": {"entries": [{"value": [*([0] * 22), 1, 0]}]}}})
        )
        self.assertFalse(auth_enabled({"maps": {}}))


if __name__ == "__main__":
    unittest.main()
