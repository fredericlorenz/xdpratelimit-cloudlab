"""Regression cases for protected-state evidence in attack trials, without loading BPF programs."""

import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_verify_attack import trial
from test_verify_attack_sender_validation import validated_trial
from verify_attack import evaluate, unpack_aggregate_evidence


def sketch_trial(*, outcome="protected", retries=1):
    summary, evidence = trial(reset=outcome == "reset", retries=retries)
    maps = evidence["maps"]
    maps["rl_config"]["entries"][0]["value"].update(
        map_mode=1, sketch_rows=3, sketch_columns=4096, sketch_seed=17
    )
    maps["rl_sketch_tat"] = {"info": {"max_entries": 12288}}
    maps["rl_sketch_guard"] = {"info": {"max_entries": 4096}}

    events = [entry["value"] for entry in maps["rl_events"]["entries"]]
    events[0]["action"] = 16
    if outcome == "reset":
        events[-retries]["action"] = 16
    else:
        for event in events[-retries:]:
            event["action"] = 13 if outcome == "protected" else 14
            event["created_ns"] = 0
            event["prior_tat_ns"] = events[10]["prior_tat_ns"] if outcome == "protected" else 0

    for name in ("rl_stats", "rl_queue_stats"):
        maps[name]["entries"][0]["values"][0]["value"]["sketch_rate_drop"] = (
            retries if outcome == "protected" else 0
        )
    return summary, evidence


def protpen_table_trial(*, promoted=True, validated=False):
    summary, evidence = validated_trial() if validated else trial(reset=False)
    maps = evidence["maps"]
    maps["rl_config"]["entries"][0]["value"]["map_mode"] = 1
    events = maps["rl_events"]["entries"]
    events[10]["value"]["action"] = 6 if promoted else 9
    if promoted:
        events[11]["value"].update(action=8, created_ns=0)

    maps["rl_protpen_tcfg"] = {
        "entries": [
            {
                "key": 0,
                "value": {
                    "buckets": 1024,
                    "ways": 4,
                    "seed": 17,
                    "seed_high": 23,
                },
            }
        ]
    }

    maps["rl_protpen_tbl"] = {"info": {"max_entries": 1024, "bytes_value": 136}}
    maps["rl_protpen_tst"] = {
        "entries": [
            {
                "key": 0,
                "values": [
                    {
                        "cpu": 1,
                        "value": {
                            "promotions": int(promoted),
                            "promotion_full": int(not promoted),
                            "protected_pass": 0,
                            "protected_drop": int(promoted),
                            "promotion_busy": 0,
                            "guard_busy_drop": 0,
                            "cold_miss_attempts": 0,
                            "reused_recovered": 0,
                            "errors": 0,
                        },
                    }
                ],
            }
        ]
    }

    return summary, evidence


class ProtectedStateEvidenceTests(unittest.TestCase):
    def test_sketch_protected_busy_and_early_pass_are_distinct(self):
        for outcome in ("protected", "busy", "reset"):
            with self.subTest(outcome=outcome):
                report = evaluate(*sketch_trial(outcome=outcome))
                self.assertTrue(report["valid"], report["failures"])
                self.assertEqual(report["outcome"], outcome)

    def test_sketch_protection_can_include_an_overlap_drop(self):
        summary, evidence = sketch_trial(retries=2)
        evidence["maps"]["rl_events"]["entries"][-1]["value"].update(action=14, prior_tat_ns=0)
        report = evaluate(summary, evidence)
        self.assertTrue(report["valid"], report["failures"])
        self.assertEqual(report["outcome"], "protected")

    def test_sketch_chaff_drops_exclude_audited_target(self):
        summary, evidence = sketch_trial()
        for name in ("rl_stats", "rl_queue_stats"):
            evidence["maps"][name]["entries"][0]["values"][0]["value"]["sketch_rate_drop"] = 3
        report = evaluate(summary, evidence)
        self.assertTrue(report["valid"], report["failures"])
        self.assertEqual(report["sketch_chaff_rate_drops"], 2)

    def test_extended_raw_configuration_decodes_seed(self):
        _, evidence = sketch_trial()
        values = evidence["maps"]["rl_config"]["entries"][0]["value"]
        fields = (
            "interval_ns",
            "tolerance_ns",
            "rate_pps",
            "burst",
            "key_mode",
            "map_mode",
            "target_saddr",
            "target_enabled",
            "trial_id",
            "sketch_rows",
            "sketch_columns",
            "sketch_seed",
        )

        evidence["maps"]["rl_config"]["entries"][0]["value"] = list(
            struct.pack("=QQIIIIIIQIIQ", *(values[field] for field in fields))
        )

        config, _ = unpack_aggregate_evidence(evidence)
        self.assertEqual(
            (config["sketch_rows"], config["sketch_columns"], config["sketch_seed"]), (3, 4096, 17)
        )

    def test_protpen_table_protection_and_failed_promotion_are_distinct(self):
        for promoted, validated, expected in (
            (True, False, "protected"),
            (True, True, "protected"),
            (False, False, "retained"),
        ):
            with self.subTest(promoted=promoted, validated=validated):
                report = evaluate(*protpen_table_trial(promoted=promoted, validated=validated))
                self.assertTrue(report["valid"], report["failures"])
                self.assertEqual(report["outcome"], expected)
                self.assertEqual(report["protpen_table"]["config"]["ways"], 4)

    def test_protpen_table_map_capacity_must_match_config(self):
        summary, evidence = protpen_table_trial()
        evidence["maps"]["rl_protpen_tbl"]["info"]["max_entries"] = 512
        with self.assertRaisesRegex(ValueError, "table size differs"):
            evaluate(summary, evidence)

    def test_retry_error_and_guard_drop_do_not_prove_retained_debt(self):
        for action, counter, outcome in (
            (11, "errors", "internal_error"),
            (12, "guard_busy_drop", "guard_busy"),
            (10, "guard_busy_drop", "guard_busy"),  # Older audit records.
        ):
            with self.subTest(action=action):
                summary, evidence = protpen_table_trial(promoted=False)
                maps = evidence["maps"]
                maps["rl_events"]["entries"][-1]["value"].update(
                    action=action, created_ns=0, prior_tat_ns=0
                )
                maps["rl_protpen_tst"]["entries"][0]["values"][0]["value"][counter] = 1
                report = evaluate(summary, evidence)
                self.assertTrue(report["valid"], report["failures"])
                self.assertEqual(report["outcome"], outcome)


if __name__ == "__main__":
    unittest.main()
