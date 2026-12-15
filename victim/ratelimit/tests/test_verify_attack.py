"""Regression cases for isolated attack evidence, without loading BPF programs."""

import argparse
import io
import json
import socket
import struct
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from verify_attack import evaluate, main, result_name, unpack_aggregate_evidence


def trial(*, reset=True, retries=1):
    interval, created, retry_time = 1_000_000_000, 10_000_000_000, 10_001_000_000
    config = dict(
        interval_ns=interval,
        tolerance_ns=9 * interval,
        rate_pps=1,
        burst=10,
        key_mode=0,
        map_mode=3,
        target_enabled=1,
        trial_id=123,
        target_saddr=int.from_bytes(socket.inet_aton("10.77.0.2"), sys.byteorder),
    )

    def event(now, action, tat, born, inserted=0):
        return dict(
            observed_ns=now,
            action=action,
            prior_tat_ns=tat,
            created_ns=born,
            inserted=inserted,
            queue=1,
            cpu=1,
        )

    events = [event(created, 3, 0, created, 1)]
    events.extend(
        event(created + i * 1000, 0, created + i * interval, created) for i in range(1, 10)
    )
    events.append(event(created + 10_000, 1, created + 10 * interval, created))
    for i in range(retries):
        if reset:
            events.append(
                event(
                    retry_time + i * 1000,
                    3 if i == 0 else (0 if i < 10 else 1),
                    retry_time + min(i, 10) * interval if i else 0,
                    retry_time,
                    int(i == 0),
                )
            )
        else:
            events.append(event(retry_time + i * 1000, 1, created + 10 * interval, created))
    passed = 10 + (min(retries, 10) if reset else 0)
    dropped = len(events) - passed
    stats = dict(
        first_created_ns=created,
        latest_created_ns=retry_time if reset else created,
        initializations=2 if reset else 1,
        map_insertions=2 if reset else 1,
        passed=passed,
        dropped=dropped,
        first_cpu=1,
        latest_cpu=1,
        first_queue=1,
        latest_queue=1,
        event_count=len(events),
        event_overflow=0,
    )
    counts = dict(
        rx=len(events) + 512,
        passed=passed + 512,
        dropped=dropped,
        bypassed=0,
        new_entries=0,
        map_inserts=0,
        insert_fail=0,
        contention_drop=0,
    )
    maps = {
        name: {"entries": [{"key": 0, "value": value}]}
        for name, value in (("rl_config", config), ("rl_target_stats", stats))
    }
    maps["rl_events"] = {"entries": [{"key": i, "value": e} for i, e in enumerate(events)]}
    for name, key in (("rl_stats", 0), ("rl_queue_stats", 1)):
        maps[name] = {"entries": [{"key": key, "values": [{"cpu": 1, "value": counts.copy()}]}]}
    summary = dict(
        schema_version=2,
        trial_id=123,
        target_source="10.77.0.2",
        chaff_profile="steered",
        target_queue=1,
        within_deadline=True,
        start_ns=1,
        warmup_end_ns=2,
        chaff_end_ns=3,
        retry_end_ns=4,
        deadline_ns=900_000_000,
        warmup_sent=11,
        warmup_intended=11,
        chaff_sent=512,
        chaff_intended=512,
        retry_sent=retries,
        retry_intended=retries,
    )
    return summary, dict(schema_version=2, maps=maps)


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


class VerifyAttackTests(unittest.TestCase):
    def test_result_name_rejects_paths(self):
        for value in ("", "../trial", "parent/trial", r"parent\trial", "trial.name", "trial__name"):
            with self.subTest(value=value), self.assertRaises(argparse.ArgumentTypeError):
                result_name(value)
        self.assertEqual(result_name("trial_name"), "trial_name")

    def test_results_directory_can_be_overridden(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            summary, evidence = trial()
            (root / "attack.json").write_text(json.dumps(summary))
            (root / "capture.json").write_text(json.dumps(evidence))
            archive = root / "controller-results"
            argv = [
                "verify_attack.py",
                "--summary",
                str(root / "attack.json"),
                "--evidence",
                str(root / "capture.json"),
                "--results-dir",
                str(archive),
                "--result-name",
                "smoke-test",
            ]
            with (
                patch("sys.argv", argv),
                redirect_stdout(io.StringIO()),
                redirect_stderr(io.StringIO()),
            ):
                self.assertEqual(main(), 0)
            self.assertTrue((archive / "smoke-test-123" / "verification.json").is_file())

    def test_verification_automatically_saves_valid_and_invalid_trials(self):
        for outcome in ("reset", "retained", "invalid"):
            with self.subTest(outcome=outcome), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                summary, evidence = trial(reset=outcome == "reset")
                if outcome == "invalid":
                    summary["chaff_sent"] -= 1
                (root / "attack.json").write_text(json.dumps(summary))
                (root / "capture.json").write_text(json.dumps(evidence))
                argv = [
                    "verify_attack.py",
                    "--summary",
                    str(root / "attack.json"),
                    "--evidence",
                    str(root / "capture.json"),
                    "--expect",
                    "either",
                ]
                with (
                    patch("sys.argv", argv),
                    patch("verify_attack.RESULTS_DIR", root / "results"),
                    redirect_stdout(io.StringIO()),
                    redirect_stderr(io.StringIO()),
                ):
                    status = main()
                saved = root / "results" / "123"
                self.assertEqual(json.loads((saved / "summary.json").read_text()), summary)
                self.assertEqual(json.loads((saved / "evidence.json").read_text()), evidence)
                report = json.loads((saved / "verification.json").read_text())
                self.assertEqual(report["outcome"], outcome)
                self.assertEqual(status, int(outcome == "invalid"))

    def test_capture_failure_still_saves_summary_and_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            summary, _ = trial()
            (root / "attack.json").write_text(json.dumps(summary))
            argv = [
                "verify_attack.py",
                "--summary",
                str(root / "attack.json"),
                "--program-id",
                "42",
            ]
            with (
                patch("sys.argv", argv),
                patch("verify_attack.RESULTS_DIR", root / "results"),
                patch("verify_attack.capture", side_effect=ValueError("capture failed")),
                redirect_stdout(io.StringIO()),
                redirect_stderr(io.StringIO()),
            ):
                self.assertEqual(main(), 1)
            saved = root / "results" / "123"
            self.assertTrue((saved / "summary.json").is_file())
            self.assertFalse((saved / "evidence.json").exists())
            self.assertEqual(
                json.loads((saved / "verification.json").read_text())["failures"],
                ["capture failed"],
            )

    def test_existing_result_is_not_overwritten(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            summary, evidence = trial()
            (root / "attack.json").write_text(json.dumps(summary))
            (root / "capture.json").write_text(json.dumps(evidence))
            argv = [
                "verify_attack.py",
                "--summary",
                str(root / "attack.json"),
                "--evidence",
                str(root / "capture.json"),
            ]
            with (
                patch("sys.argv", argv),
                patch("verify_attack.RESULTS_DIR", root / "results"),
                redirect_stdout(io.StringIO()),
                redirect_stderr(io.StringIO()),
            ):
                self.assertEqual(main(), 0)
                saved = root / "results" / "123" / "verification.json"
                original = saved.read_bytes()
                self.assertEqual(main(), 1)
                self.assertEqual(saved.read_bytes(), original)

    def test_reset_and_retained(self):
        for reset in (True, False):
            with self.subTest(reset=reset):
                report = evaluate(*trial(reset=reset))
                self.assertTrue(report["valid"], report["failures"])
                self.assertEqual(report["outcome"], "reset" if reset else "retained")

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

    def test_eviction_before_first_drop(self):
        for reset in (True, False):
            with self.subTest(reset=reset):
                summary, evidence = trial(reset=reset)
                summary["warmup_sent"] = summary["warmup_intended"] = 10
                events = evidence["maps"]["rl_events"]["entries"]
                events.pop(10)
                for index, event in enumerate(events):
                    event["key"] = index
                stats = evidence["maps"]["rl_target_stats"]["entries"][0]["value"]
                stats["event_count"] -= 1
                stats["dropped"] -= 1
                for name in ("rl_stats", "rl_queue_stats"):
                    counts = evidence["maps"][name]["entries"][0]["values"][0]["value"]
                    counts["rx"] -= 1
                    counts["dropped"] -= 1
                report = evaluate(summary, evidence)
                self.assertTrue(report["valid"], report["failures"])
                self.assertEqual(report["outcome"], "reset" if reset else "retained")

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

    def test_retry_can_exhaust_fresh_burst(self):
        report = evaluate(*trial(retries=11))
        self.assertTrue(report["valid"], report["failures"])
        self.assertEqual(report["outcome"], "reset")

    def test_missing_chaff_rejected_for_both_outcomes(self):
        for reset in (True, False):
            with self.subTest(reset=reset):
                summary, evidence = trial(reset=reset)
                for name in ("rl_stats", "rl_queue_stats"):
                    evidence["maps"][name]["entries"][0]["values"][0]["value"]["passed"] -= 512
                report = evaluate(summary, evidence)
                self.assertFalse(report["valid"])
                self.assertTrue(any("chaff loss" in f for f in report["failures"]))

    def test_extra_traffic_reports_counts_without_accepting_trial(self):
        summary, evidence = trial()
        for name in ("rl_stats", "rl_queue_stats"):
            evidence["maps"][name]["entries"][0]["values"][0]["value"]["passed"] += 89
        report = evaluate(summary, evidence)
        self.assertFalse(report["valid"])
        self.assertEqual(report["expected_ipv4_packets"], 524)
        self.assertEqual(report["observed_ipv4_packets"], 613)
        self.assertEqual(report["observed_target_packets"], 12)

    def test_missteered_chaff_rejected_but_unsteered_control_allowed(self):
        summary, evidence = trial(reset=False)
        entry = evidence["maps"]["rl_queue_stats"]["entries"][0]
        entry["values"][0]["value"]["passed"] -= 512
        evidence["maps"]["rl_queue_stats"]["entries"].append(
            {"key": 2, "values": [{"cpu": 1, "value": {"passed": 512, "dropped": 0}}]}
        )
        report = evaluate(summary, evidence)
        self.assertFalse(report["valid"])
        self.assertIn(
            "steered chaff did not all reach the target queue and CPU", report["failures"]
        )
        summary["chaff_profile"] = "random"
        report = evaluate(summary, evidence)
        self.assertTrue(report["valid"], report["failures"])
        self.assertEqual(
            report["victim_packets_by_queue_cpu"],
            [{"queue": 1, "cpu": 1, "packets": 12}, {"queue": 2, "cpu": 1, "packets": 512}],
        )

    def test_expected_missteering_is_valid_and_preserves_limiter_outcome(self):
        summary, evidence = trial()
        summary["target_queue"] = 2
        queue_entries = evidence["maps"]["rl_queue_stats"]["entries"]
        target_queue = queue_entries[0]["values"][0]["value"]
        target_queue.update(passed=11, dropped=1)
        queue_entries.append(
            {
                "key": 2,
                "values": [
                    {
                        "cpu": 1,
                        "value": {
                            "passed": 512,
                            "dropped": 0,
                            "bypassed": 0,
                            "new_entries": 0,
                            "map_inserts": 0,
                            "insert_fail": 0,
                            "contention_drop": 0,
                        },
                    }
                ],
            }
        )

        report = evaluate(summary, evidence, expect="missteered")

        self.assertTrue(report["valid"], report["failures"])
        self.assertEqual("missteered", report["outcome"])
        self.assertEqual("reset", report["limiter_outcome"])
        self.assertEqual("missteered", report["steering_outcome"])
        self.assertEqual({1: 0, 2: 512}, report["chaff_packets_by_queue"])

    def test_missteered_is_an_accepted_cli_expectation(self):
        summary, evidence = trial()
        summary["target_queue"] = 2
        queue_entries = evidence["maps"]["rl_queue_stats"]["entries"]
        queue_entries[0]["values"][0]["value"].update(passed=11, dropped=1)
        queue_entries.append(
            {
                "key": 2,
                "values": [
                    {
                        "cpu": 1,
                        "value": {
                            "passed": 512,
                            "dropped": 0,
                            "bypassed": 0,
                            "new_entries": 0,
                            "map_inserts": 0,
                            "insert_fail": 0,
                            "contention_drop": 0,
                        },
                    }
                ],
            }
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "attack.json").write_text(json.dumps(summary))
            (root / "capture.json").write_text(json.dumps(evidence))
            argv = [
                "verify_attack.py",
                "--summary",
                str(root / "attack.json"),
                "--evidence",
                str(root / "capture.json"),
                "--expect",
                "missteered",
            ]
            with (
                patch("sys.argv", argv),
                patch("verify_attack.RESULTS_DIR", root / "results"),
                redirect_stdout(io.StringIO()),
                redirect_stderr(io.StringIO()),
            ):
                self.assertEqual(main(), 0)
            report = json.loads((root / "results" / "123" / "verification.json").read_text())
            self.assertEqual("missteered", report["outcome"])

    def test_inconsistent_cpu_counters_rejected(self):
        summary, evidence = trial()
        evidence["maps"]["rl_stats"]["entries"][0]["values"][0]["cpu"] = 2
        report = evaluate(summary, evidence)
        self.assertFalse(report["valid"])
        self.assertIn("victim global and queue counters disagree by CPU", report["failures"])

    def test_raw_counter_decoding(self):
        summary, evidence = trial()
        for name in ("rl_stats", "rl_queue_stats"):
            value = evidence["maps"][name]["entries"][0]["values"][0]
            value["value"] = list(struct.pack("=9Q", 524, 0, 523, 1, 0, 0, 0, 0, 0))
        report = evaluate(summary, evidence)
        self.assertTrue(report["valid"], report["failures"])

    def test_natural_recovery_rejected(self):
        summary, evidence = trial()
        retry = evidence["maps"]["rl_events"]["entries"][-1]["value"]
        retry["observed_ns"] = retry["created_ns"] = 11_000_000_000
        stats = evidence["maps"]["rl_target_stats"]["entries"][0]["value"]
        stats["latest_created_ns"] = 11_000_000_000
        report = evaluate(summary, evidence)
        self.assertFalse(report["valid"])
        self.assertIn("retry reached victim at or after natural recovery", report["failures"])

    def test_overflow_rejected(self):
        summary, evidence = trial()
        evidence["maps"]["rl_target_stats"]["entries"][0]["value"]["event_overflow"] = 1
        with self.assertRaisesRegex(ValueError, "overflowed"):
            evaluate(summary, evidence)


if __name__ == "__main__":
    unittest.main()
