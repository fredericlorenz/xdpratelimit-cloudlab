#!/usr/bin/env python3

import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from experiment_config import load_configuration
from verify_sender_validation import verify


def counter(value):
    fields = ("control_passed", "control_dropped", "new_key_rejected", "permission_consumed")
    return {field: value.get(field, 0) for field in fields}


def evidence(auth, regular_packets, pps=100, burst=20, insertions=None):
    insertions = regular_packets if insertions is None else insertions
    stats = {
        "rx": regular_packets,
        "passed": regular_packets,
        "map_inserts": insertions,
    }
    return {
        "maps": {
            "rl_auth_cfg": {
                "entries": [
                    {
                        "key": 0,
                        "value": {
                            "interval_ns": 1_000_000_000 // pps,
                            "tolerance_ns": (burst - 1) * (1_000_000_000 // pps),
                            "daddr": 0,
                            "port": 0,
                            "enabled": 1,
                        },
                    }
                ]
            },
            "rl_auth_stats": {
                "entries": [{"key": 0, "values": [{"cpu": 0, "value": counter(auth)}]}],
            },
            "rl_stats": {
                "entries": [{"key": 0, "values": [{"cpu": 0, "value": stats}]}],
            },
        },
    }


class ConfigTests(unittest.TestCase):
    def test_focused_configs_expand_repeated_scenarios(self):
        root = Path(__file__).resolve().parents[2]
        expected = {
            "sender-validation-admission.yaml": ("admission", 5),
            "sender-validation-replay.yaml": ("replay", 5),
            "sender-validation-budget.yaml": ("budget", 10),
            "sender-validation-handshake.yaml": ("handshake", 5),
            "sender-validation-hot-path.yaml": ("hot-path", 5),
        }
        for filename, (mode, count) in expected.items():
            with self.subTest(filename=filename):
                _, scenarios = load_configuration(
                    root / "configs/cloudlab/mlx5/mitigations" / filename
                )
                self.assertEqual(count, len(scenarios))
                self.assertTrue(
                    all(
                        scenario["settings"]["validation"]["mode"] == mode for scenario in scenarios
                    )
                )


class VerifierTests(unittest.TestCase):
    def test_admission_requires_transcript_and_exact_xdp_counters(self):
        scenario = {
            "mode": "admission",
            "trial_id": 1,
            "sources": ["10.77.0.2", "10.77.0.3"],
            "validation_pps": 100,
            "validation_burst": 20,
        }
        records = [
            {
                "source": source,
                "challenge_received": True,
                "ack_received": True,
                "application_reply_received": True,
            }
            for source in scenario["sources"]
        ]
        transcript = {
            "schema_version": 1,
            "trial_id": 1,
            "mode": "admission",
            "reply_capable_admissions": records,
            "cookie_replays": [],
        }
        report = verify(
            scenario,
            transcript,
            evidence(
                {
                    "control_passed": 4,
                    "permission_consumed": 2,
                },
                2,
            ),
        )
        self.assertTrue(report["valid"])

        incomplete = copy.deepcopy(transcript)
        incomplete["reply_capable_admissions"].pop()
        self.assertFalse(
            verify(
                scenario,
                incomplete,
                evidence(
                    {
                        "control_passed": 4,
                        "permission_consumed": 2,
                    },
                    2,
                ),
            )["valid"]
        )

    def test_replay_is_separate_from_independent_admission(self):
        scenario = {
            "mode": "replay",
            "trial_id": 2,
            "sources": ["10.77.0.2", "10.77.0.3"],
            "validation_pps": 100,
            "validation_burst": 20,
        }
        transcript = {
            "schema_version": 1,
            "trial_id": 2,
            "mode": "replay",
            "reply_capable_admissions": [
                {"source": source, "application_reply_received": True}
                for source in scenario["sources"]
            ],
            "cookie_replays": [
                {"case": "same-address-before-expiry", "ack_received": True},
                {"case": "different-address", "ack_received": False},
                {"case": "same-address-after-expiry", "ack_received": False},
            ],
        }
        report = verify(
            scenario,
            transcript,
            evidence(
                {
                    "control_passed": 7,
                    "permission_consumed": 2,
                },
                2,
            ),
        )
        self.assertTrue(report["valid"])

        transcript["cookie_replays"].pop()
        self.assertFalse(
            verify(
                scenario,
                transcript,
                evidence(
                    {
                        "control_passed": 7,
                        "permission_consumed": 2,
                    },
                    2,
                ),
            )["valid"]
        )

    def test_budget_requires_complete_accounting_and_expected_drop_path(self):
        scenario = {
            "mode": "budget",
            "trial_id": 3,
            "sources": ["10.77.0.2"],
            "packets": 16,
            "expect_budget_drops": True,
            "validation_pps": 1,
            "validation_burst": 4,
        }
        transcript = {
            "schema_version": 1,
            "trial_id": 3,
            "mode": "budget",
            "packets_sent": 16,
            "send_duration_ns": 1000,
            "reply_capable_admissions": [],
            "cookie_replays": [],
        }
        self.assertTrue(
            verify(
                scenario,
                transcript,
                evidence(
                    {
                        "control_passed": 4,
                        "control_dropped": 12,
                    },
                    0,
                    1,
                    4,
                ),
            )["valid"]
        )
        self.assertTrue(
            verify(
                scenario,
                transcript,
                evidence(
                    {
                        "control_passed": 4,
                        "control_dropped": 12,
                        "new_key_rejected": 4,
                    },
                    4,
                    1,
                    4,
                    insertions=0,
                ),
            )["valid"]
        )
        self.assertFalse(
            verify(
                scenario,
                transcript,
                evidence(
                    {
                        "control_passed": 4,
                        "control_dropped": 11,
                    },
                    0,
                    1,
                    4,
                ),
            )["valid"]
        )

    def test_handshake_requires_all_samples_and_matching_counters(self):
        scenario = {
            "mode": "handshake",
            "trial_id": 4,
            "sources": ["10.77.0.2"],
            "samples": 2,
            "validation_pps": 100,
            "validation_burst": 20,
        }

        samples = [
            {
                "ack_received": True,
                "application_reply_received": True,
                "total_ns": value,
                "application_rtt_ns": 100,
            }
            for value in (200, 300)
        ]

        transcript = {
            "schema_version": 1,
            "trial_id": 4,
            "mode": "handshake",
            "samples": samples,
            "reply_capable_admissions": [{"source": "10.77.0.2"}],
            "cookie_replays": [],
        }

        report = verify(
            scenario,
            transcript,
            evidence(
                {
                    "control_passed": 4,
                    "permission_consumed": 1,
                },
                2,
                insertions=1,
            ),
        )

        self.assertTrue(report["valid"])
        self.assertEqual(200, report["metrics"]["first_admission_protocol_exchange_ns"])
        self.assertEqual(
            300, report["metrics"]["established_source_protocol_exchange_ns"]["median"]
        )

        transcript["samples"].pop()
        self.assertFalse(
            verify(
                scenario,
                transcript,
                evidence(
                    {
                        "control_passed": 4,
                        "permission_consumed": 1,
                    },
                    2,
                    insertions=1,
                ),
            )["valid"]
        )

    def test_hot_path_requires_complete_paired_samples(self):
        scenario = {"mode": "hot-path", "repeat": 100, "rounds": 2}
        transcript = {
            "method": "BPF_PROG_TEST_RUN",
            "path": "existing-source",
            "repeat": 100,
            "rounds": 2,
            "off_ns": [10, 11],
            "on_ns": [12, 14],
        }
        self.assertTrue(verify(scenario, transcript, {})["valid"])
        transcript["on_ns"].pop()
        self.assertFalse(verify(scenario, transcript, {})["valid"])


if __name__ == "__main__":
    unittest.main()
