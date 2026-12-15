"""Offline checks for calibrated profiles and confirmed candidate pools."""

import json
import tempfile
import types
import unittest
from pathlib import Path

from no_key_attack.candidate_pool import size_list, source_pool
from no_key_attack.oracle_profile import resolve_oracle_settings


class ProfileTests(unittest.TestCase):
    def test_profile_supplies_burst_and_target_with_explicit_override(self):
        document = {
            "schema_version": 1,
            "kind": "attacker_oracle_profile",
            "status": "complete",
            "target": {"source": "10.77.0.9"},
            "operational": {
                "burst_packets": 10,
                "deadline_ms": 60,
                "timeout_ms": 7,
                "flush_keys": 1024,
            },
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "profile.json"
            path.write_text(json.dumps(document), encoding="utf-8")
            args = types.SimpleNamespace(oracle_profile=path, flush_keys=None, burst_packets=None)
            settings = resolve_oracle_settings(args)
            self.assertEqual(
                (settings.source, settings.burst_packets, settings.flush_keys),
                ("10.77.0.9", 10, 1024),
            )
            args.flush_keys = 2048
            self.assertEqual(resolve_oracle_settings(args).flush_keys, 2048)

    def test_rejects_profile_for_a_different_saved_target(self):
        document = {
            "schema_version": 1,
            "kind": "attacker_oracle_profile",
            "status": "complete",
            "target": {"source": "10.77.0.9"},
            "operational": {"burst_packets": 10},
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "profile.json"
            path.write_text(json.dumps(document), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "differs from the saved target"):
                resolve_oracle_settings(
                    types.SimpleNamespace(oracle_profile=path),
                    source_target={"source": "10.77.0.2"},
                )

    def test_rejects_explicit_override_of_a_saved_target(self):
        args = types.SimpleNamespace(oracle_profile=None, source="10.77.0.9")
        with self.assertRaisesRegex(ValueError, "explicit source differs"):
            resolve_oracle_settings(args, source_target={"source": "10.77.0.2"})

    def test_invalid_operational_values_are_rejected(self):
        args = types.SimpleNamespace(oracle_profile=None, deadline_ms=10, timeout_ms=10)
        with self.assertRaisesRegex(ValueError, "deadline_ms must exceed"):
            resolve_oracle_settings(args)


class CandidatePoolTests(unittest.TestCase):
    def test_ranked_pool_requires_confirmed_continuous_replay(self):
        document = {
            "schema_version": 1,
            "method": "binary-oracle-group-testing",
            "status": "complete",
            "oracle_settings": {"source": "10.77.0.2"},
            "selected_set": [
                {
                    "source": "10.100.0.1",
                    "source_port": 30000,
                    "destination_port": 1235,
                }
            ],
            "evaluations": [
                {
                    "size": 1,
                    "steady_state_admissions": [True] * 50,
                }
            ],
        }
        flows, config = source_pool(document)
        self.assertEqual((len(flows), config["source"]), (1, "10.77.0.2"))
        document["evaluations"][0]["steady_state_admissions"][-1] = False
        with self.assertRaisesRegex(ValueError, "continuous validation"):
            source_pool(document)

    def test_confirmed_pool_enforces_network_and_destination_port(self):
        document = {
            "schema_version": 1,
            "status": "complete",
            "set_confirmed": True,
            "configuration": {
                "candidate_network": "10.100.0.0/16",
                "chaff_port": 1235,
            },
            "learned_set": [
                {
                    "source": "10.100.0.1",
                    "source_port": 30000,
                    "destination_port": 1235,
                }
            ],
        }
        self.assertEqual(1, len(source_pool(document)[0]))
        document["learned_set"][0]["destination_port"] = 1234
        with self.assertRaisesRegex(ValueError, "destination port"):
            source_pool(document)

        document["status"] = "failed"
        with self.assertRaisesRegex(ValueError, "no confirmed batch"):
            source_pool(document)

    def test_size_list_sorts_and_deduplicates(self):
        self.assertEqual([4, 8, 12], size_list("12,4,8,4", 16))
        with self.assertRaises(ValueError):
            size_list("4,20", 16)


if __name__ == "__main__":
    unittest.main()
