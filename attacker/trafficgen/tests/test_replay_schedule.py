#!/usr/bin/env python3

import json
import tempfile
import types
import unittest
from pathlib import Path

from no_key_attack.network_oracle import ChaffTuple
from no_key_attack.oracle_profile import DEFAULTS
from no_key_attack.replay_schedule import (
    load_schedule,
    new_result,
    replay_cycles,
    search_prefixes,
)


class ReplayOracle:
    def __init__(self, admissions):
        self.settings = types.SimpleNamespace(**DEFAULTS)
        self.admissions = iter(admissions)
        self.sent_packets = 0
        self.clock = 1_000_000_000

    def flush(self):
        pass

    def target_blocked(self, _count, phase, _first_admitted):
        self.clock += 1_000_000
        return self.clock, phase + 1

    def send_chaff(self, sequence):
        self.sent_packets += len(sequence)
        self.clock += 1_000_000

    def target_probe(self, _count, _phase, _timeout_ms):
        self.clock += 1_000_000
        return next(self.admissions), self.clock


class ReplayScheduleTests(unittest.TestCase):
    def test_loads_a_nonempty_versioned_schedule(self):
        document = {
            "schema_version": 1,
            "name": "class-2",
            "packet_sequence": [
                {
                    "source": "10.100.0.1",
                    "source_port": 30000,
                    "destination_port": 1235,
                }
            ],
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "schedule.json"
            path.write_text(json.dumps(document), encoding="utf-8")
            loaded, sequence = load_schedule(path)

        self.assertEqual("class-2", loaded["name"])
        self.assertEqual(1, len(sequence))

    def test_replay_stops_on_the_first_failed_admission(self):
        settings = types.SimpleNamespace(**DEFAULTS)
        sequence = [types.SimpleNamespace(source="10.100.0.1")]
        result = new_result({"name": "test"}, sequence, settings, cycles=3, measure_timing=False)

        replay_cycles(ReplayOracle([True, False, True]), sequence, result)

        self.assertEqual([True, False], result["admissions"])
        self.assertEqual("failed", result["status"])

    def test_prefix_search_selects_first_reliable_candidate_count(self):
        settings = types.SimpleNamespace(**DEFAULTS)
        sequence = []
        for index in range(4):
            flow = ChaffTuple(f"10.100.0.{index + 1}", 20000 + index, 1235)
            sequence.extend([flow, flow])

        result = new_result({"name": "ranked"}, sequence, settings, cycles=2, measure_timing=False)
        search_prefixes(ReplayOracle([False, True, True]), sequence, result, [2, 3, 4])

        self.assertEqual(3, result["selected_prefix_size"])
        self.assertEqual(6, result["chaff_packets_per_cycle"])
        self.assertEqual([False], result["prefix_attempts"][0]["admissions"])
        self.assertEqual([True, True], result["prefix_attempts"][1]["admissions"])
        self.assertEqual("complete", result["status"])

    def test_failed_prefix_search_reports_its_last_attempt(self):
        settings = types.SimpleNamespace(**DEFAULTS)
        flow = ChaffTuple("10.100.0.1", 20000, 1235)
        result = new_result(
            {"name": "ranked"}, [flow, flow], settings, cycles=1, measure_timing=False
        )

        search_prefixes(ReplayOracle([False]), [flow, flow], result, [1])

        self.assertEqual([False], result["admissions"])
        self.assertEqual(2, result["chaff_packets_per_cycle"])
        self.assertIsNone(result["selected_prefix_size"])
        self.assertEqual("failed", result["status"])


if __name__ == "__main__":
    unittest.main()
