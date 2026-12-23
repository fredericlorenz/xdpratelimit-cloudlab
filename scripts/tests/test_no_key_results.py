#!/usr/bin/env python3

import json
import socket
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from no_key_results import verify_victim_evidence, workflow_outcome


def evidence(initializations=2, map_insertions=2, latest_created_ns=200, max_entries=64):
    target_source = int.from_bytes(socket.inet_aton("10.77.0.2"), sys.byteorder)

    return {
        "schema_version": 2,
        "maps": {
            "rl_config": {
                "entries": [
                    {
                        "key": 0,
                        "value": {
                            "interval_ns": 1_000_000_000,
                            "tolerance_ns": 0,
                            "rate_pps": 1,
                            "burst": 1,
                            "key_mode": 0,
                            "map_mode": 1,
                            "target_saddr": target_source,
                            "target_enabled": 1,
                            "trial_id": 123,
                        },
                    }
                ]
            },
            "rl_target_stats": {
                "entries": [
                    {
                        "key": 0,
                        "value": {
                            "first_created_ns": 100,
                            "latest_created_ns": latest_created_ns,
                            "initializations": initializations,
                            "map_insertions": map_insertions,
                            "passed": 2,
                            "dropped": 2,
                            "first_cpu": 0,
                            "latest_cpu": 0,
                            "first_queue": 0,
                            "latest_queue": 0,
                            "event_count": 4,
                            "event_overflow": 0,
                        },
                    }
                ]
            },
            "rl_state": {"info": {"max_entries": max_entries}},
        },
    }


def configuration():
    return {
        "limiter": {
            "rate_pps": 1,
            "burst": 1,
            "map_mode": "shared-local",
            "target_source": "10.77.0.2",
        }
    }


class NoKeyResultTests(unittest.TestCase):
    def test_victim_evidence_requires_the_expected_map_and_reinsertion(self):
        capacity = {"derived_max_entries": 64}
        accepted = verify_victim_evidence(evidence(), configuration(), capacity, 123)
        rejected = verify_victim_evidence(evidence(1, 1, 100, 63), configuration(), capacity, 123)

        self.assertTrue(accepted["valid"])
        self.assertEqual("reset-confirmed", accepted["outcome"])
        self.assertFalse(rejected["valid"])
        self.assertEqual("no-reset-observed", rejected["outcome"])
        self.assertEqual(2, len(rejected["failures"]))

    def test_summarizes_workflow_artifacts(self):
        documents = {
            "direct-replay.json": {
                "status": "complete",
                "replay_admissions": [True, True],
            },
            "rank-result.json": {
                "status": "complete",
                "selected_set": [{"source": "10.100.0.1"}],
                "selected_size": 1,
                "holdout": [True, False],
            },
            "rank-replay.json": {
                "status": "complete",
                "runs": [
                    {
                        "extra_keys": 0,
                        "start_state": "flush",
                        "unique_sources": 16,
                        "executed_cycles": 1000,
                        "admitted": 998,
                    }
                ],
            },
            "blind-sweep.json": {
                "status": "complete",
                "trials": [
                    {"count": 16, "admitted": True},
                    {"count": 16, "admitted": False},
                    {"count": 32, "admitted": True},
                ],
            },
            "class-model-result.json": {"status": "validated"},
            "class-model-replay.json": {
                "status": "complete",
                "admissions": [True, True],
                "chaff_packets_per_cycle": 48,
            },
            "class-minimal.json": {
                "status": "complete",
                "minimal_size": 18,
                "runs": [
                    {
                        "extra_keys": 2,
                        "start_state": "flush",
                        "unique_sources": 20,
                        "executed_cycles": 1000,
                        "admitted": 1000,
                    }
                ],
            },
            "class-transfer.json": {
                "status": "complete",
                "model_active_class": 1,
                "targets": [
                    {
                        "target_port": 50002,
                        "target_class": 3,
                        "executed_cycles": 1000,
                        "admitted": 1000,
                    }
                ],
            },
            "rank-generalization.json": {
                "status": "complete",
                "holdouts": [{"count": 16}, {"count": 20}],
                "trials": [
                    {"kind": "predicted", "count": 16, "admitted": True},
                    {"kind": "predicted", "count": 16, "admitted": False},
                    {"kind": "control", "count": 16, "admitted": False},
                ],
            },
        }

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name, document in documents.items():
                (root / name).write_text(json.dumps(document), encoding="utf-8")

            direct = workflow_outcome(root, "direct")
            rank = workflow_outcome(root, "rank")
            blind = workflow_outcome(root, "blind")
            class_model = workflow_outcome(root, "class-model")
            generalization = workflow_outcome(root, "rank-generalization")

        self.assertEqual("completed", direct["outcome"])
        self.assertEqual(1, rank["selected_size"])
        self.assertEqual(998, rank["replays"][0]["admitted"])
        self.assertEqual({"trials": 2, "admitted": 1}, blind["counts"]["16"])
        self.assertEqual("completed", class_model["outcome"])
        self.assertEqual(48, class_model["chaff_packets_per_cycle"])
        self.assertEqual(18, class_model["minimal_size"])
        self.assertEqual(20, class_model["minimal_replays"][0]["unique_sources"])
        self.assertEqual(3, class_model["transfers"][0]["target_class"])
        self.assertEqual(2, generalization["holdout_sets"])
        self.assertEqual(
            {"trials": 2, "admitted": 1},
            generalization["counts"]["predicted"]["16"],
        )


if __name__ == "__main__":
    unittest.main()
