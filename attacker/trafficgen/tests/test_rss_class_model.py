"""Checks for the affine RSS-class hypothesis with a learned or fixed number of class bits."""

import ipaddress
import random
import unittest

from no_key_attack.rss_class_model import (
    choose_port,
    fit_consensus,
    make_schedules,
    port_basis,
    syndrome,
    tuple_vector,
)


MASKS = ((0xACE1 << 16) | 0x0105, (0x531B << 16) | 0x0402)
THIRD_MASK = (0x1F2E << 16) | 0x2830


class QuotientFitTests(unittest.TestCase):
    def test_consensus_recovers_the_class_and_its_bit_count(self):
        for masks in (MASKS[:1], MASKS, MASKS + (THIRD_MASK,)):
            with self.subTest(class_bits=len(masks)):
                rng = random.Random(43)
                basis = port_basis(masks)
                vectors = []
                for index in range(144):
                    source = rng.randrange(1, 65535)
                    class_index = 0 if index < 130 else 1 + index % ((1 << len(masks)) - 1)
                    port = choose_port(source, class_index, masks, basis, rng)
                    vectors.append((source << 16) | port)
                rng.shuffle(vectors)

                fitted = fit_consensus(
                    vectors, attempts=3000, base_count=12, sample_size=34, seed=118
                )
                self.assertEqual(len(fitted["masks"]), len(masks))
                self.assertGreaterEqual(len(fitted["support"]), 130)
                base = vectors[fitted["base_index"]]
                self.assertTrue(
                    all(
                        syndrome(vectors[index] ^ base, fitted["masks"]) == 0
                        for index in fitted["support"]
                    )
                )

    def test_fixed_bits_restrict_the_fit_to_that_class_count(self):
        rng = random.Random(43)
        basis = port_basis(MASKS)
        vectors = []
        for index in range(144):
            source = rng.randrange(1, 65535)
            port = choose_port(source, 0 if index < 130 else 1 + index % 3, MASKS, basis, rng)
            vectors.append((source << 16) | port)

        for bits in (1, 2):
            with self.subTest(bits=bits):
                fitted = fit_consensus(
                    vectors, attempts=3000, base_count=12, sample_size=34, seed=118, bits=bits
                )
                self.assertEqual(bits, len(fitted["masks"]))

    def test_fit_requires_distinct_vectors_and_enough_samples(self):
        with self.assertRaisesRegex(ValueError, "distinct tuples"):
            fit_consensus([0] * 40, attempts=1, base_count=1, sample_size=34, seed=1)


class ScheduleTests(unittest.TestCase):
    def test_schedules_use_fresh_sources_and_select_each_class(self):
        network = ipaddress.IPv4Network("10.100.0.0/16")
        excluded = {"10.100.0.1", "10.100.0.2"}
        sources, schedules = make_schedules(
            network, MASKS, excluded, count=8, repeats=2, seed=7, destination_port=1235
        )

        self.assertEqual(len(sources), 8)
        self.assertFalse(set(sources) & excluded)
        for class_index, packets in schedules.items():
            self.assertEqual(len(packets), 16)
            for packet in packets:
                vector = tuple_vector(packet, network)
                self.assertEqual(syndrome(vector, MASKS), class_index)

    def test_schedules_cover_every_class_of_a_three_bit_model(self):
        masks = MASKS + (THIRD_MASK,)
        _, schedules = make_schedules(
            "10.100.0.0/16", masks, set(), count=2, repeats=1, seed=7, destination_port=1235
        )

        self.assertEqual(sorted(schedules), list(range(8)))
        for class_index, packets in schedules.items():
            for packet in packets:
                vector = tuple_vector(packet, "10.100.0.0/16")
                self.assertEqual(syndrome(vector, masks), class_index)

    def test_requested_sources_must_be_fresh_usable_hosts(self):
        network = ipaddress.IPv4Network("10.100.0.0/16")
        with self.assertRaisesRegex(ValueError, "training pool"):
            make_schedules(
                network,
                MASKS,
                {"10.100.0.3"},
                count=1,
                repeats=1,
                seed=1,
                destination_port=1235,
                requested_sources=["10.100.0.3"],
            )
        with self.assertRaisesRegex(ValueError, "IPv4 /16"):
            make_schedules(
                "10.100.0.0/24", MASKS, set(), count=1, repeats=1, seed=1, destination_port=1235
            )


if __name__ == "__main__":
    unittest.main()
