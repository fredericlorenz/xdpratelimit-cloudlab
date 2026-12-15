#!/usr/bin/env python3

import json
import tempfile
import types
import unittest
from pathlib import Path

from no_key_attack.oracle_profile import DEFAULTS
from no_key_attack.replay_schedule import load_schedule, new_result, replay_cycles


class ReplayOracle:
    settings = types.SimpleNamespace(settle_ms=0, timeout_ms=20, deadline_ms=900)

    def __init__(self, admissions):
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


if __name__ == "__main__":
    unittest.main()
