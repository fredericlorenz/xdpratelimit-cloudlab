"""Regression cases for sender-validation evidence in attack trials, without loading BPF programs."""

import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_verify_attack import trial
from verify_attack import evaluate


def validated_trial():
    summary, evidence = trial(reset=False)
    maps = evidence["maps"]
    maps["rl_auth_cfg"] = {
        "entries": [
            {
                "key": 0,
                "value": {
                    "interval_ns": 10_000_000,
                    "tolerance_ns": 190_000_000,
                    "daddr": "10.77.0.1",
                    "port": 1234,
                    "enabled": 1,
                },
            }
        ]
    }

    maps["rl_auth_stats"] = {
        "entries": [
            {
                "key": 0,
                "values": [
                    {
                        "cpu": 0,
                        "value": {
                            "new_key_rejected": 200,
                            "permission_consumed": 0,
                            "control_passed": 1,
                            "control_dropped": 0,
                        },
                    },
                    {
                        "cpu": 1,
                        "value": {
                            "new_key_rejected": 312,
                            "permission_consumed": 1,
                            "control_passed": 1,
                            "control_dropped": 0,
                        },
                    },
                ],
            }
        ]
    }

    for name in ("rl_stats", "rl_queue_stats"):
        counts = maps[name]["entries"][0]["values"][0]["value"]
        counts["passed"] -= 512
        counts["dropped"] += 512
        counts["map_inserts"] = 1
    return summary, evidence


class SenderValidationEvidenceTests(unittest.TestCase):
    def test_validated_trial_proves_chaff_rejection_and_single_insertion(self):
        summary, evidence = validated_trial()
        report = evaluate(summary, evidence, expect="retained")
        self.assertTrue(report["valid"], report["failures"])
        self.assertEqual(report["admission_stats"]["new_key_rejected"], 512)
        self.assertEqual(report["state_map_insertions"], 1)

        evidence["maps"]["rl_auth_cfg"]["entries"][0]["value"] = list(
            struct.pack("=QQIHH", 10_000_000, 190_000_000, 0, 1234, 1)
        )
        for value in evidence["maps"]["rl_auth_stats"]["entries"][0]["values"]:
            fields = value["value"]
            value["value"] = list(
                struct.pack(
                    "=4Q",
                    *(
                        fields[name]
                        for name in (
                            "control_passed",
                            "control_dropped",
                            "new_key_rejected",
                            "permission_consumed",
                        )
                    ),
                )
            )

        self.assertTrue(evaluate(summary, evidence, expect="retained")["valid"])

    def test_disabled_admission_config_keeps_existing_verification(self):
        summary, evidence = trial()
        evidence["maps"]["rl_auth_cfg"] = {
            "entries": [{"key": 0, "value": list(struct.pack("=QQIHH", 0, 0, 0, 0, 0))}]
        }
        self.assertTrue(evaluate(summary, evidence)["valid"])

    def test_validated_trial_rejects_missing_admission_evidence(self):
        summary, evidence = validated_trial()
        del evidence["maps"]["rl_auth_stats"]
        with self.assertRaises(KeyError):
            evaluate(summary, evidence, expect="retained")

    def test_validated_trial_rejects_wrong_admission_counts(self):
        for change, failure in (
            ("new_key_rejected", "did not reject every chaff packet"),
            ("permission_consumed", "did not consume exactly one target permit"),
            ("map_inserts", "unexpected limiter state insertions"),
        ):
            with self.subTest(change=change):
                summary, evidence = validated_trial()
                if change == "map_inserts":
                    evidence["maps"]["rl_stats"]["entries"][0]["values"][0]["value"][change] = 2
                else:
                    evidence["maps"]["rl_auth_stats"]["entries"][0]["values"][1]["value"][
                        change
                    ] += 1
                report = evaluate(summary, evidence, expect="retained")
                self.assertFalse(report["valid"])
                self.assertTrue(any(failure in item for item in report["failures"]))


if __name__ == "__main__":
    unittest.main()
