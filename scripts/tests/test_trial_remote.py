#!/usr/bin/env python3

import json
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import trial_remote


def route_table(*rows):
    result = SimpleNamespace(stdout=json.dumps(rows))
    return SimpleNamespace(remote_command=Mock(return_value=result))


class RouteTests(unittest.TestCase):
    def test_existing_route_inside_a_planned_blackhole_is_rejected(self):
        broader = route_table({"dst": "default"}, {"dst": "10.0.0.0/8"})
        trial_remote.check_victim_routes(broader, ["10.100.0.0/16"])

        for destination in ("10.100.0.0/16", "10.100.8.0/24"):
            with self.assertRaisesRegex(trial_remote.TrialError, "inside planned blackhole"):
                trial_remote.check_victim_routes(
                    route_table({"dst": destination}), ["10.100.0.0/16"]
                )

    def test_blackholes_must_be_installed_and_not_overridden(self):
        installed = {"dst": "10.100.0.0/14", "type": "blackhole"}
        host = {"dst": "10.192.0.7", "type": "blackhole"}
        trial_remote.require_victim_blackholes(
            route_table(installed, host), ["10.100.0.0/14", "10.192.0.7/32"]
        )

        with self.assertRaisesRegex(trial_remote.TrialError, "missing victim blackhole"):
            trial_remote.require_victim_blackholes(route_table(installed), ["10.192.0.0/11"])
        with self.assertRaisesRegex(trial_remote.TrialError, "overrides a victim blackhole"):
            trial_remote.require_victim_blackholes(
                route_table(installed, {"dst": "10.103.0.0/16", "dev": "eno1"}),
                ["10.100.0.0/14"],
            )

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


class AttachTests(unittest.TestCase):
    def test_protpen_table_configuration_reaches_remote_loader(self):
        controller = SimpleNamespace(
            settings={"remote_repository": "/local/repository"}, remote_command=Mock()
        )
        settings = {
            "network": {"victim_experiment_ip": "10.77.0.1", "queue_count": 4},
            "rss": {"input_transform": "symmetric-or-xor", "apply_equal": True},
            "limiter": {
                "rate_pps": 1,
                "burst": 10,
                "key": "source",
                "map_mode": "shared-local",
                "target_source": "10.77.0.2",
                "protpen_table_buckets": 1024,
                "protpen_table_ways": 4,
                "protpen_table_seed": 17,
            },
            "traffic": {"destination_port": 1234},
        }

        trial_remote.attach_and_export(controller, settings, 42, "/tmp/trial", 64)

        command = controller.remote_command.call_args.args[1]
        self.assertEqual([1024, 4, 17], command[-9:-6])
        self.assertEqual([0, 4096, "", "table", 1, ""], command[-6:])


class NetemTests(unittest.TestCase):
    def test_netem_points_select_node_and_direction(self):
        controller = SimpleNamespace(
            settings={"remote_repository": "/repo"},
            remote_command=Mock(return_value=SimpleNamespace(returncode=0)),
        )
        settings = {
            "network": {
                "victim_experiment_ip": "10.77.0.1",
                "attacker_experiment_ip": "10.77.0.2",
                "netem": {
                    "attacker_ingress": {"delay_ms": 17, "jitter_us": 300, "limit_packets": 5000},
                    "attacker": {"delay_ms": 17, "jitter_us": 300, "limit_packets": 100_000},
                },
            }
        }
        self.assertEqual(
            ["attacker", "attacker_ingress"], trial_remote.configured_netem_points(settings)
        )

        trial_remote.control_netem(controller, settings, "/tmp/t/1", "attacker_ingress", "start")
        role, command = controller.remote_command.call_args.args[:2]
        self.assertEqual("attacker", role)
        self.assertEqual(["start", "/tmp/t/1", "10.77.0.2", "ingress", 17, 300, 5000], command[2:])

        trial_remote.control_netem(
            controller, settings, "/tmp/t/1", "attacker_ingress", "stop", check=False
        )
        command = controller.remote_command.call_args.args[1]
        self.assertEqual(["stop", "/tmp/t/1", "10.77.0.2", "ingress"], command[2:])


if __name__ == "__main__":
    unittest.main()
