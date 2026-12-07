"""Deterministic checks for adaptive rank size selection."""

import unittest

from no_key_attack.rank_search import (adaptive_calibration, adaptive_prefix,
                                       prune_redundant, size_spec)


class RankSearchTests(unittest.TestCase):
    def test_pruning_removes_only_strictly_redundant_tuple(self):
        required = {1, 2, 3}

        def outcomes(candidate):
            return [required <= set(candidate)] * 4

        selected, rounds = prune_redundant(
            [1, 2, 3, 4], outcomes,
            lambda candidate: [required <= set(candidate)] * 5)
        self.assertEqual([1, 2, 3], selected)
        self.assertEqual([4], rounds[0]["removed_indices"])
        self.assertEqual([], rounds[1]["removed_indices"])

    def test_pruning_removes_multiple_redundant_tuples_in_one_round(self):
        required = {1, 2}

        def outcomes(candidate):
            return [required <= set(candidate)] * 4

        selected, rounds = prune_redundant(
            [1, 2, 3, 4], outcomes,
            lambda candidate: [required <= set(candidate)] * 5)
        self.assertEqual([1, 2], selected)
        self.assertEqual([3, 4], rounds[0]["removed_indices"])
        self.assertTrue(all(rounds[0]["combined_removal"][
            "steady_state_admissions"]))

    def test_size_spec_accepts_auto_and_explicit_sizes(self):
        self.assertIsNone(size_spec("auto", 64))
        self.assertEqual([4, 8, 16], size_spec("16,4,8,4", 64))
        with self.assertRaisesRegex(ValueError, "candidate pool"):
            size_spec("4,65", 64)

    def test_calibration_brackets_the_observed_transition(self):
        calls = []

        def measure(size):
            calls.append(size)
            successes = min(5, max(0, size - 14))
            return [True] * successes + [False] * (5 - successes)

        outcomes, selected, search = adaptive_calibration(128, 5, measure)
        self.assertEqual(16, search["largest_below_half"])
        self.assertEqual(17, search["smallest_at_least_half"])
        self.assertEqual(16, selected)
        self.assertEqual([1, 2, 4, 8, 16, 32, 24, 20, 18, 17], calls)
        self.assertEqual(set(map(str, calls)), set(outcomes))

    def test_prefix_search_refines_a_coarse_bracket(self):
        calls = []

        def validate(size):
            calls.append(size)
            return size >= 17

        selected, search = adaptive_prefix(16, 128, validate)
        self.assertEqual(17, selected)
        self.assertEqual(16, search["largest_failed"])
        self.assertEqual(17, search["smallest_passed"])
        self.assertEqual([16, 32, 24, 20, 18, 17], calls)


if __name__ == "__main__":
    unittest.main()
