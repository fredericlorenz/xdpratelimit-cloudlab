"""Offline tests for direct admission-oracle calibration and discovery."""

import json
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch

from no_key_attack.calibrate import ROUND_TRIP_SAMPLES, choose_window, measure_round_trip
from no_key_attack.direct import discover, load_set
from no_key_attack.network_oracle import ChaffTuple, OracleError


class DiscoveryTests(unittest.TestCase):
    def test_discovery_doubles_the_batch_and_confirms_it(self):
        class FakeOracle:
            def __init__(self):
                self.calls = []

            def score(self, flows, label, repeats, required):
                self.calls.append((label, len(flows), repeats, required))
                return label in ("search-4", "confirm")

        pool = [ChaffTuple(f"10.100.0.{index}", 20000 + index, 1235) for index in range(1, 9)]
        oracle = FakeOracle()
        learned = discover(oracle, pool, 2, 8, 3, 2, 5)
        self.assertEqual(learned, pool[:4])
        self.assertEqual(
            oracle.calls,
            [
                ("no-chaff-control", 0, 3, 1),
                ("search-2", 2, 3, 2),
                ("search-4", 4, 3, 2),
                ("confirm", 4, 5, 4),
            ],
        )

    def test_failed_continuous_replay_resumes_with_a_larger_batch(self):
        class FakeOracle:
            def __init__(self):
                self.calls = []

            def score(self, flows, label, repeats, required):
                self.calls.append((label, len(flows), repeats, required))
                return label != "no-chaff-control"

        pool = [ChaffTuple(f"10.100.0.{index}", 20000 + index, 1235) for index in range(1, 9)]
        validated = []

        def replayable(flows):
            validated.append(len(flows))
            return len(flows) == 4

        oracle = FakeOracle()
        learned = discover(oracle, pool, 2, 8, 3, 2, 5, replayable)

        self.assertEqual(pool[:4], learned)
        self.assertEqual([2, 4], validated)
        self.assertIn(("confirm", 2, 5, 4), oracle.calls)
        self.assertIn(("confirm", 4, 5, 4), oracle.calls)

    def test_flush_grows_with_the_candidate_batch(self):
        class FakeOracle:
            def __init__(self):
                self.settings = types.SimpleNamespace(flush_keys=1)
                self.flushes = []

            def score(self, flows, label, repeats, required):
                self.flushes.append((label, self.settings.flush_keys))
                return label in ("search-4", "confirm")

        pool = [ChaffTuple(f"10.100.0.{index}", 20000 + index, 1235) for index in range(1, 9)]
        oracle = FakeOracle()
        discover(oracle, pool, 2, 8, 3, 2, 5, flush_factor=2)
        self.assertEqual(
            oracle.flushes,
            [("no-chaff-control", 4), ("search-2", 4), ("search-4", 8), ("confirm", 8)],
        )

    def test_no_chaff_admission_invalidates_the_oracle(self):
        oracle = types.SimpleNamespace(score=lambda *_: True)
        with self.assertRaisesRegex(OracleError, "no-chaff control"):
            discover(oracle, [], 1, 1, 1, 1, 1)


class CalibrationTests(unittest.TestCase):
    def test_window_uses_sixty_percent_of_shortest_recovery(self):
        self.assertEqual(choose_window([105, 99], 10, 5), (59, 7))
        with self.assertRaisesRegex(OracleError, "too short"):
            choose_window([10, 12], 10, 5)

    def test_measured_round_trip_bounds_the_probe_timeout(self):
        self.assertEqual(choose_window([1000, 1000], 10, 5, 40), (600, 40))
        with self.assertRaisesRegex(OracleError, "too short"):
            choose_window([105, 99], 10, 5, 30)

    @patch("no_key_attack.calibrate.time.sleep")
    def test_round_trip_is_timed_on_admitted_probes(self, _sleep):
        replies = []
        oracle = types.SimpleNamespace(
            target_probe=lambda *_: (replies.pop(0), 0) if replies else (False, 0)
        )
        replies.extend([True] * ROUND_TRIP_SAMPLES)
        self.assertEqual(ROUND_TRIP_SAMPLES, len(measure_round_trip(oracle, 1, 100)))
        with self.assertRaisesRegex(OracleError, "did not reply"):
            measure_round_trip(oracle, 1, 100)


class ReplaySetTests(unittest.TestCase):
    def test_replay_set_must_match_the_current_target(self):
        configuration = {
            "source": "10.77.0.2",
            "destination": "10.77.0.1",
            "source_port": 50000,
            "destination_port": 1234,
            "chaff_port": 1235,
            "candidate_network": "10.100.0.0/16",
        }

        document = {
            "schema_version": 1,
            "status": "complete",
            "set_confirmed": True,
            "configuration": configuration,
            "learned_set": [
                {
                    "source": "10.100.0.1",
                    "source_port": 20001,
                    "destination_port": 1235,
                }
            ],
        }

        settings = types.SimpleNamespace(
            **{
                field: configuration[field]
                for field in configuration
                if field != "candidate_network"
            }
        )
        args = types.SimpleNamespace(candidate_network="10.100.0.0/16")

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "set.json"
            path.write_text(json.dumps(document), encoding="utf-8")
            self.assertEqual(len(load_set(path, args, settings)), 1)

            settings.source_port = 50001
            with self.assertRaisesRegex(ValueError, "source_port differs"):
                load_set(path, args, settings)


if __name__ == "__main__":
    unittest.main()
