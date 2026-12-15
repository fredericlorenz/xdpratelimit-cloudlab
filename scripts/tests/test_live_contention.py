#!/usr/bin/env python3

import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import verify_live_contention


FIELDS = (
    "rx",
    "bypassed",
    "passed",
    "dropped",
    "new_entries",
    "map_inserts",
    "insert_fail",
    "contention_drop",
    "sketch_misses",
    "sketch_inherited",
    "sketch_rate_drop",
    "sketch_busy_drop",
    "sketch_fail_drop",
)


def value(**overrides):
    return {field: overrides.get(field, 0) for field in FIELDS}


def evidence(rows):
    queue_entries = []
    by_cpu = {}
    for queue, cpu, fields in rows:
        queue_entries.append({"key": queue, "values": [{"cpu": cpu, "value": fields}]})
        aggregate = by_cpu.setdefault(cpu, value())
        for field in FIELDS:
            aggregate[field] += fields[field]
    return {
        "program": {"id": 7},
        "maps": {
            "rl_queue_stats": {"entries": queue_entries},
            "rl_stats": {
                "entries": [
                    {
                        "key": 0,
                        "values": [
                            {"cpu": cpu, "value": fields} for cpu, fields in sorted(by_cpu.items())
                        ],
                    }
                ]
            },
            "rl_config": {
                "entries": [
                    {
                        "key": 0,
                        "value": {
                            "interval_ns": 200000,
                            "tolerance_ns": 199800000,
                            "rate_pps": 5000,
                            "burst": 1000,
                            "key_mode": 0,
                            "map_mode": 1,
                            "target_saddr": 0,
                            "target_enabled": 0,
                            "trial_id": 1,
                            "sketch_rows": 3,
                            "sketch_columns": 4096,
                            "sketch_seed": 1,
                        },
                    }
                ]
            },
            "rl_protpen_tcfg": {
                "entries": [
                    {"key": 0, "value": {"buckets": 0, "ways": 4, "seed": 0, "seed_high": 0}}
                ]
            },
            "rl_auth_cfg": {
                "entries": [
                    {
                        "key": 0,
                        "value": {
                            "interval_ns": 0,
                            "tolerance_ns": 0,
                            "daddr": 0,
                            "port": 0,
                            "enabled": 0,
                        },
                    }
                ]
            },
            "rl_sketch_tat": {"info": {"max_entries": 12288}},
            "rl_sketch_guard": {"info": {"max_entries": 4096}},
        },
    }


def snapshot(rx, tx, rows, driver=None):
    return {
        "link": {
            "stats64": {
                "rx": {"packets": rx, "dropped": 0, "errors": 0},
                "tx": {"packets": tx, "dropped": 0, "errors": 0},
            }
        },
        "driver_stats": driver or {},
        "interface_stats": {},
        "xdp_evidence": evidence(rows),
    }


class LiveContentionTests(unittest.TestCase):
    def settings(self):
        return {
            "network": {"queue_count": 4, "irq_affinity": {"cpus": [0, 1, 2, 3]}},
            "limiter": {"sketch_rows": 3, "sketch_columns": 4096, "rate_pps": 5000, "burst": 1000},
            "traffic": {"rate_pps": 1000, "flow_seed": 7},
            "live_contention": {
                "flows": 4,
                "packets": 1000,
                "expected_active_queues": 4,
                "minimum_received_fraction": 0.99,
                "maximum_background_packets": 5,
            },
        }

    def test_complete_zero_busy_drop_is_valid(self):
        settings = self.settings()
        sender = {
            "kind": "workload",
            "profile": "source-flows",
            "interleaved": True,
            "flows": 4,
            "flow_seed": 7,
            "intended": 1000,
            "sent": 1000,
            "rate_pps": 1000,
            "duration_ns": 2_000_000_000,
            "predicted_queues": [0, 1, 2, 3],
        }
        before = snapshot(100, 50, [])
        rows = [(queue, queue, value(rx=250, passed=250)) for queue in range(4)]
        after = snapshot(1100, 50, rows, {"rx_steer_missed_packets": 1})
        attacker_before = snapshot(0, 10, [])
        attacker_after = snapshot(0, 1010, [], {"rx_steer_missed_packets": 4})

        report = verify_live_contention.evaluate(
            settings, sender, before, after, attacker_before, attacker_after
        )

        self.assertTrue(report["valid"], report["failures"])
        self.assertEqual(0, report["sketch_busy_drop"])
        self.assertEqual(500, report["received_rate_pps"])
        self.assertEqual([0, 1, 2, 3], report["active_queues"])
        self.assertEqual(4, report["nic_loss"]["attacker_driver"]["rx_steer_missed_packets"])
        self.assertEqual(1, report["nic_loss"]["victim_driver"]["rx_steer_missed_packets"])

        busy_rows = [(0, 0, value(rx=250, passed=249, dropped=1, sketch_busy_drop=1)), *rows[1:]]
        busy = verify_live_contention.evaluate(
            settings,
            sender,
            before,
            snapshot(1099, 50, busy_rows, {"rx_steer_missed_packets": 1}),
            attacker_before,
            attacker_after,
        )
        self.assertTrue(busy["valid"], busy["failures"])

        missing_rows = [(0, 0, value(rx=249, passed=249)), *rows[1:]]
        missing = verify_live_contention.evaluate(
            settings,
            sender,
            before,
            snapshot(1099, 50, missing_rows, {"rx_steer_missed_packets": 1}),
            attacker_before,
            attacker_after,
        )
        self.assertIn("driver counters report packet loss or errors", missing["failures"])

        sender["duration_ns"] = 0
        invalid_duration = verify_live_contention.evaluate(
            settings, sender, before, after, attacker_before, attacker_after
        )
        self.assertIn("sender duration is missing or invalid", invalid_duration["failures"])

    def test_sender_tx_loss_is_invalid(self):
        settings = self.settings()
        sender = {
            "kind": "workload",
            "profile": "source-flows",
            "interleaved": True,
            "flows": 4,
            "flow_seed": 7,
            "intended": 1000,
            "sent": 1000,
            "rate_pps": 1000,
            "duration_ns": 1_000_000_000,
            "predicted_queues": [0, 1, 2, 3],
        }
        rows = [(queue, queue, value(rx=250, passed=250)) for queue in range(4)]
        report = verify_live_contention.evaluate(
            settings,
            sender,
            snapshot(0, 0, []),
            snapshot(1000, 0, rows),
            snapshot(0, 0, []),
            snapshot(0, 1000, [], {"tx_errors": 1}),
        )
        self.assertFalse(report["valid"])
        self.assertIn("driver counters report packet loss or errors", report["failures"])

    def test_missing_queue_spread_is_invalid(self):
        settings = self.settings()
        sender = {
            "kind": "workload",
            "profile": "source-flows",
            "interleaved": True,
            "flows": 4,
            "flow_seed": 7,
            "intended": 1000,
            "sent": 1000,
            "rate_pps": 1000,
            "duration_ns": 1_000_000_000,
            "predicted_queues": [0, 1, 2, 3],
        }
        before = snapshot(0, 0, [])
        after = snapshot(1000, 0, [(0, 0, value(rx=1000, passed=1000))])
        report = verify_live_contention.evaluate(
            settings, sender, before, after, snapshot(0, 0, []), snapshot(0, 1000, [])
        )
        self.assertFalse(report["valid"])
        self.assertTrue(any("queue spread" in failure for failure in report["failures"]))

    def test_bounded_bypassed_traffic_is_accounted_for(self):
        settings = self.settings()
        sender = {
            "kind": "workload",
            "profile": "source-flows",
            "interleaved": True,
            "flows": 4,
            "flow_seed": 7,
            "intended": 1000,
            "sent": 1000,
            "rate_pps": 1000,
            "duration_ns": 1_000_000_000,
            "predicted_queues": [0, 1, 2, 3],
        }
        rows = [(0, 0, value(rx=252, bypassed=2, passed=250))]
        rows += [(queue, queue, value(rx=250, passed=250)) for queue in range(1, 4)]
        report = verify_live_contention.evaluate(
            settings,
            sender,
            snapshot(0, 0, []),
            snapshot(1002, 0, rows),
            snapshot(0, 0, []),
            snapshot(0, 1000, []),
        )
        self.assertTrue(report["valid"], report["failures"])
        self.assertEqual(report["xdp_bypassed_packets"], 2)

    def test_unbalanced_rss_flows_are_invalid(self):
        settings = self.settings()
        settings["live_contention"].update(flows=8, maximum_flow_imbalance=2)
        sender = {
            "kind": "workload",
            "profile": "source-flows",
            "interleaved": True,
            "flows": 8,
            "flow_seed": 7,
            "intended": 1000,
            "sent": 1000,
            "rate_pps": 1000,
            "duration_ns": 1_000_000_000,
            "predicted_queues": [0, 0, 0, 0, 1, 1, 2, 3],
        }
        rows = [
            (queue, queue, value(rx=packets, passed=packets))
            for queue, packets in enumerate((500, 250, 125, 125))
        ]
        report = verify_live_contention.evaluate(
            settings,
            sender,
            snapshot(0, 0, []),
            snapshot(1000, 0, rows),
            snapshot(0, 0, []),
            snapshot(0, 1000, []),
        )
        self.assertFalse(report["valid"])
        self.assertTrue(any("flow imbalance" in failure for failure in report["failures"]))

    def test_changed_limiter_configuration_is_invalid(self):
        settings = self.settings()
        sender = {
            "kind": "workload",
            "profile": "source-flows",
            "interleaved": True,
            "flows": 4,
            "flow_seed": 7,
            "intended": 1000,
            "sent": 1000,
            "rate_pps": 1000,
            "duration_ns": 1_000_000_000,
            "predicted_queues": [0, 1, 2, 3],
        }
        rows = [(queue, queue, value(rx=250, passed=250)) for queue in range(4)]
        before = snapshot(0, 0, [])
        after = snapshot(1000, 0, rows)
        after["xdp_evidence"]["maps"]["rl_config"]["entries"][0]["value"]["sketch_seed"] = 2
        report = verify_live_contention.evaluate(
            settings, sender, before, after, snapshot(0, 0, []), snapshot(0, 1000, [])
        )
        self.assertFalse(report["valid"])
        self.assertIn("limiter configuration changed during trial", report["failures"])

    def test_pair_summary_rejects_noncomparable_rates(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            condition = {
                "queue_count": 4,
                "flows": 16,
                "requested_rate_pps": 1000,
                "seed": 1,
                "packets": 1000,
                "limiter_rate_pps": 5000,
                "limiter_burst": 1000,
            }

            for enabled, rate in ((False, 1000), (True, 700)):
                trial = root / str(enabled)
                trial.mkdir()

                (trial / "verification.json").write_text(
                    json.dumps(
                        {
                            "valid": True,
                            "condition": {**condition, "sketch_enabled": enabled},
                            "received_rate_pps": rate,
                            "sketch_busy_drop": 0,
                            "xdp_received_packets": 1000,
                            "ordinary_limiter_drops": 0,
                            "state_contention_drop": 0,
                        }
                    ),
                    encoding="utf-8",
                )

            output = root / "summary.json"
            sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
            import summarize_live_contention

            status = summarize_live_contention.main(
                [
                    str(root),
                    "--output",
                    str(output),
                ]
            )
            self.assertEqual(1, status)
            self.assertIn("non-comparable", output.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
