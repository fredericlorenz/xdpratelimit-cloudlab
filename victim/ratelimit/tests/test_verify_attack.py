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
from verify_attack import evaluate, main, result_name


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

    def test_archived_raw_events_with_probe_tags(self):
        summary, evidence = trial()
        fields = ("observed_ns", "prior_tat_ns", "created_ns", "cpu", "queue", "action", "inserted")
        for entry in evidence["maps"]["rl_events"]["entries"]:
            event = [entry["value"][field] for field in fields]
            entry["value"] = list(struct.pack("=QQQIIIIIIII", *event, 7, 1, 2, 0))
        report = evaluate(summary, evidence)
        self.assertTrue(report["valid"], report["failures"])

    def test_reset_counts_retries_the_original_allowance_would_drop(self):
        report = evaluate(*trial(retries=11))
        self.assertTrue(report["valid"], report["failures"])
        self.assertEqual(10, report["premature_admissions"])
        self.assertEqual(
            (10, 0, 10),
            (report["admissions"], report["retained_admissions"], report["excess_admissions"]),
        )
        self.assertEqual(10_000.0, report["excess_pps"])

    def test_retry_after_natural_recovery_passes_without_premature_admission(self):
        summary, evidence = trial(reset=False)
        retry = evidence["maps"]["rl_events"]["entries"][-1]["value"]
        retry["observed_ns"], retry["action"] = 11_000_000_000, 0
        stats = evidence["maps"]["rl_target_stats"]["entries"][0]["value"]
        stats["passed"] += 1
        stats["dropped"] -= 1

        report = evaluate(summary, evidence)
        self.assertTrue(report["valid"], report["failures"])
        self.assertEqual("retained", report["outcome"])
        self.assertEqual(0, report["premature_admissions"])
        self.assertEqual(
            (1, 1, 0),
            (report["admissions"], report["retained_admissions"], report["excess_admissions"]),
        )
        self.assertLessEqual(report["victim_margin_ns"], 0)

    def test_each_cycle_counts_its_own_reset(self):
        summary, evidence = trial()
        maps = evidence["maps"]
        events = maps["rl_events"]["entries"]
        second = dict(events[-1]["value"], observed_ns=10_101_000_000, created_ns=10_101_000_000)
        events.append({"key": len(events), "value": second})
        summary.update(cycles=2, retry_sent=2, retry_intended=2, chaff_sent=1024)
        summary["chaff_intended"] = 1024
        stats = maps["rl_target_stats"]["entries"][0]["value"]
        stats.update(event_count=len(events), latest_created_ns=second["created_ns"])
        stats.update(initializations=3, map_insertions=3, passed=stats["passed"] + 1)
        for name in ("rl_stats", "rl_queue_stats"):
            maps[name]["entries"][0]["values"][0]["value"]["passed"] += 513

        report = evaluate(summary, evidence)
        self.assertTrue(report["valid"], report["failures"])
        self.assertEqual("reset", report["outcome"])
        self.assertEqual(2, report["resets"])
        self.assertEqual(2, report["premature_admissions"])

    def test_target_packets_during_the_chaff_follow_the_warmup(self):
        for reset in (True, False):
            with self.subTest(reset=reset):
                summary, evidence = trial(reset=reset, retries=2)
                summary.update(during_sent=1, during_intended=1, retry_sent=1, retry_intended=1)
                report = evaluate(summary, evidence)
                self.assertTrue(report["valid"], report["failures"])
                self.assertEqual("reset" if reset else "retained", report["outcome"])
                self.assertEqual(int(reset), report["resets"])

    def test_prefill_packets_count_as_other_sources_on_the_target_queue(self):
        summary, evidence = trial()
        summary.update(prefill_sent=64, prefill_intended=64)
        for name in ("rl_stats", "rl_queue_stats"):
            evidence["maps"][name]["entries"][0]["values"][0]["value"]["passed"] += 64

        report = evaluate(summary, evidence)
        self.assertTrue(report["valid"], report["failures"])
        self.assertEqual({1: 512}, report["chaff_packets_by_queue"])

    def test_overflow_rejected(self):
        summary, evidence = trial()
        evidence["maps"]["rl_target_stats"]["entries"][0]["value"]["event_overflow"] = 1
        with self.assertRaisesRegex(ValueError, "overflowed"):
            evaluate(summary, evidence)


if __name__ == "__main__":
    unittest.main()
