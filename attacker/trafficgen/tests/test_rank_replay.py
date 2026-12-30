#!/usr/bin/env python3

import types
import unittest
from dataclasses import asdict

from no_key_attack.network_oracle import ChaffTuple
from no_key_attack.oracle_profile import DEFAULTS
from no_key_attack.rank_replay import ranked_sets, run_replays


class ReplayOracle:
    def __init__(self, admissions):
        self.settings = types.SimpleNamespace(**{**DEFAULTS, "chaff_packets_per_key": 2})
        self.admissions = iter(admissions)
        self.flushes = []
        self.anchors = []
        self.clock = 1_000_000_000

    def flush(self, packets_per_key=None):
        self.flushes.append(packets_per_key)

    def target_blocked(self, _count, phase, first_admitted):
        self.anchors.append(first_admitted is None)
        self.clock += 1_000_000
        return self.clock, phase + 1

    def send_chaff(self, _sequence):
        self.clock += 1_000_000

    def target_probe(self, _count, _phase, _timeout_ms):
        self.clock += 1_000_000
        return next(self.admissions), self.clock


class RankReplayTests(unittest.TestCase):
    def test_margins_add_the_next_ranked_candidates(self):
        pool = [ChaffTuple(f"10.100.0.{index + 1}", 20000 + index, 1235) for index in range(5)]
        rank = {
            "status": "complete",
            "selected_indices": [1, 3],
            "selected_set": [asdict(pool[1]), asdict(pool[3])],
            "scores": [{"index": index} for index in (3, 0, 1, 4, 2)],
        }

        sets = ranked_sets(rank, pool, [0, 2])

        self.assertEqual([pool[1], pool[3]], sets[0])
        self.assertEqual([pool[1], pool[3], pool[0], pool[4]], sets[2])

    def test_replay_records_misses_and_restarts_with_a_normal_flush_after_one(self):
        oracle = ReplayOracle([True, True, True, True, False, True])
        flows = [ChaffTuple("10.100.0.1", 20000, 1235)]
        result = {"runs": []}

        run_replays(oracle, {0: flows}, ["flush", "single-packet-flush"], 3, result)

        first, second = result["runs"]
        self.assertEqual([None, 1, None], oracle.flushes)
        self.assertEqual([True, False, False, True, False, True], oracle.anchors)
        self.assertEqual(3, first["admitted"])
        self.assertEqual(2, first["chaff_packets_per_cycle"])
        self.assertEqual(2, second["admitted"])
        self.assertEqual([2], second["missed_cycles"])
        self.assertEqual("complete", result["status"])


if __name__ == "__main__":
    unittest.main()
