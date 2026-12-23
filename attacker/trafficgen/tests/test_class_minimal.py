#!/usr/bin/env python3

import unittest

from no_key_attack.class_minimal import minimal_sets
from no_key_attack.network_oracle import ChaffTuple


class CapacityOracle:
    """Evict the target once a set holds at least the capacity."""

    def __init__(self, capacity):
        self.capacity = capacity
        self.sizes = []

    def trial(self, flows, _label):
        self.sizes.append(len(flows))
        return len(flows) >= self.capacity

    def cycle(self, flows, cycles, _label):
        return [len(flows) >= self.capacity] * cycles


class MinimalSetTests(unittest.TestCase):
    def test_search_finds_the_capacity_and_appends_margins(self):
        flows = [ChaffTuple(f"10.100.0.{key + 1}", 20000 + key, 1235) for key in range(40)]
        result = {"search": []}

        sets = minimal_sets(CapacityOracle(17), flows, [0, 2], result)

        self.assertEqual(result["minimal_size"], 17)
        self.assertEqual(result["search_bounds"]["largest_failed"], 16)
        self.assertEqual({extra: len(chosen) for extra, chosen in sets.items()}, {0: 17, 2: 19})
        self.assertEqual(sets[2][:17], flows[:17])

    def test_margin_beyond_the_searched_sources_is_rejected(self):
        flows = [ChaffTuple(f"10.100.0.{key + 1}", 20000 + key, 1235) for key in range(18)]

        with self.assertRaisesRegex(ValueError, "margin"):
            minimal_sets(CapacityOracle(17), flows, [0, 2], {"search": []})


if __name__ == "__main__":
    unittest.main()
