import ipaddress
import random
import unittest

from no_key_attack.rank_generalization import (
    fit_source_projection,
    packet_schedule,
    predict_port,
    select_holdout,
)


def ranked_tuples():
    rng = random.Random(13)
    masks = (0x9D35, 0x6B47)
    rows = []

    for suffix in rng.sample(range(1, 65535), 2000):
        port = rng.randrange(1024, 65536)
        same_class = all(
            ((suffix & mask).bit_count() ^ (port & (mask ^ 0xFFFF)).bit_count()) % 2 == 0
            for mask in masks
        )
        if same_class:
            rows.append(
                {
                    "source": str(ipaddress.IPv4Address(0x0A640000 | suffix)),
                    "source_port": port,
                    "destination_port": 1235,
                }
            )
        if len(rows) == 80:
            return rows, masks

    raise AssertionError("could not construct synthetic ranked tuples")


class RankGeneralizationTests(unittest.TestCase):
    def test_projection_predicts_fresh_addresses(self):
        rows, masks = ranked_tuples()
        model = fit_source_projection(rows, "10.100.0.0/16")
        predicted, controls = select_holdout(model, 32, 29)

        self.assertEqual(16, model["source_projection_rank"])
        self.assertEqual(32, len(predicted))
        self.assertEqual(
            [row["source"] for row in predicted],
            [row["source"] for row in controls],
        )
        self.assertEqual(
            64,
            len(packet_schedule("holdout", predicted, 2)["packet_sequence"]),
        )

        for row in predicted:
            suffix = int(ipaddress.IPv4Address(row["source"])) & 0xFFFF
            self.assertTrue(
                all(
                    (
                        (suffix & mask).bit_count()
                        ^ (row["source_port"] & (mask ^ 0xFFFF)).bit_count()
                    )
                    % 2
                    == 0
                    for mask in masks
                )
            )

    def test_holdout_sets_can_be_disjoint(self):
        rows, _masks = ranked_tuples()
        model = fit_source_projection(rows, "10.100.0.0/16")
        first, _controls = select_holdout(model, 32, 29)
        excluded = {row["source"] for row in first}
        second, _controls = select_holdout(model, 32, 30, excluded)

        self.assertFalse(excluded & {row["source"] for row in second})

    def test_projection_rejects_an_uncovered_address(self):
        model = fit_source_projection(
            [
                {
                    "source": "10.100.0.1",
                    "source_port": 1234,
                    "destination_port": 1235,
                },
                {
                    "source": "10.100.0.3",
                    "source_port": 5678,
                    "destination_port": 1235,
                },
            ],
            "10.100.0.0/16",
        )

        with self.assertRaisesRegex(ValueError, "observed affine span"):
            predict_port(model, "10.100.0.2")


if __name__ == "__main__":
    unittest.main()
