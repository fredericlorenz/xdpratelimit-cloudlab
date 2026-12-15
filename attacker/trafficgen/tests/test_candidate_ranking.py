"""Checks for ranking candidates from binary admission trials."""

import unittest

from no_key_attack.candidate_ranking import rank_prefix


class CandidateRankingTests(unittest.TestCase):
    def setUp(self):
        self.rows = [
            {"indices": [0, 1], "admitted": True},
            {"indices": [1, 2], "admitted": False},
            {"indices": [0, 2], "admitted": True},
            {"indices": [1, 2], "admitted": False},
        ]

    def test_ranking_uses_only_the_requested_observed_prefix(self):
        scores = rank_prefix(self.rows, 3, 3)
        self.assertEqual(scores[0], (0, 1.0))
        self.assertEqual([index for index, _ in scores], [0, 1, 2])

    def test_trials_must_straddle_the_admission_threshold(self):
        with self.assertRaisesRegex(ValueError, "straddle"):
            rank_prefix(self.rows, 3, 1)

    def test_limit_must_not_exceed_the_available_observations(self):
        with self.assertRaisesRegex(ValueError, "within the observed"):
            rank_prefix(self.rows, 3, 5)

    def test_candidate_indices_must_be_distinct_and_in_range(self):
        for indices in ([0, 0], [0, 3]):
            rows = [
                {"indices": indices, "admitted": True},
                {"indices": [1, 2], "admitted": False},
            ]
            with (
                self.subTest(indices=indices),
                self.assertRaisesRegex(ValueError, "invalid candidate indices"),
            ):
                rank_prefix(rows, 3, 2)

    def test_admission_result_must_be_boolean(self):
        self.rows[0]["admitted"] = 1
        with self.assertRaisesRegex(ValueError, "binary admission"):
            rank_prefix(self.rows, 3, 3)


if __name__ == "__main__":
    unittest.main()
