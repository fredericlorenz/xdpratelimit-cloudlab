#!/usr/bin/env python3

import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import trial_remote


class RouteTests(unittest.TestCase):
    def test_preexisting_route_is_rejected(self):
        controller = SimpleNamespace(
            remote_command=Mock(return_value=SimpleNamespace(
                stdout="blackhole 10.100.0.0/16 proto static\n")),
        )

        with self.assertRaisesRegex(trial_remote.TrialError, "pre-existing victim route"):
            trial_remote.check_victim_routes(controller, ["10.100.0.0/16"])

    def test_route_cleanup_removes_only_an_exact_blackhole(self):
        controller = SimpleNamespace(
            remote=Mock(return_value=SimpleNamespace(returncode=0)),
        )

        errors = trial_remote.remove_victim_routes(controller, ["10.100.0.0/16"])

        self.assertEqual([], errors)
        script = controller.remote.call_args.args[1]
        self.assertIn("ip -o route show exact 10.100.0.0/16", script)
        self.assertIn("sudo ip route del blackhole 10.100.0.0/16", script)
        self.assertIn("elif [[ -n $line ]]; then exit 1", script)

    def test_route_cleanup_reports_remote_failure(self):
        controller = SimpleNamespace(
            remote=Mock(return_value=SimpleNamespace(returncode=1)),
        )

        errors = trial_remote.remove_victim_routes(controller, ["10.100.0.0/16"])

        self.assertEqual(["remove route 10.100.0.0/16 exited with 1"], errors)


if __name__ == "__main__":
    unittest.main()
