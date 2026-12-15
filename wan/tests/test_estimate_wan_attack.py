#!/usr/bin/env python3

import json
import random
import tempfile
import unittest
from argparse import Namespace
from pathlib import Path

import estimate_wan_attack as estimator
from test_analyze_wan_bursts import write_trace


def settings(**overrides):
    values = {
        "pool": 40,
        "same_fraction": 0.25,
        "repeats": [1, 4],
        "rounds": 30,
        "seed": 2,
        "aggregate": "mean",
        "noise_scale": 1.0,
    }
    values.update(overrides)
    return Namespace(**values)


class EstimateWanAttackTests(unittest.TestCase):
    def test_separable_classes_without_noise_rank_perfectly(self):
        lan = [{"same": [100_000, 110_000], "different": [0, 5_000]}]
        same_count, results = estimator.estimate(lan, [[0] * 400], settings())

        self.assertEqual(10, same_count)
        for result in results:
            self.assertEqual(1.0, result["top_precision"]["p05"])
            self.assertEqual(1.0, result["auc"]["median"])

    def test_large_noise_needs_repeats(self):
        rng = random.Random(5)
        lan = [{"same": [80_000], "different": [0]}]
        noise = [[rng.gauss(0, 400_000) for _ in range(20_000)]]
        _, (single, many) = estimator.estimate(lan, noise, settings(repeats=[1, 100], rounds=20))

        self.assertLess(single["auc"]["median"], 0.7)
        self.assertGreater(many["auc"]["median"], single["auc"]["median"] + 0.15)

    def test_client_trace_without_baseline_uses_the_loaded_rtt(self):
        with tempfile.TemporaryDirectory() as directory:
            prefix = write_trace(directory, [(34_000_000, 34_100_000, 34_150_000)])
            series, _, info = estimator.load_noise(f"{prefix}.csv", "none")

        self.assertEqual([34_150_000 - 20_000], series)
        self.assertEqual("wan-burst-trace", info["format"])

    def test_lan_run_drops_outliers_and_requires_both_classes(self):
        same = {"class": "same", "baseline_kernel_rtt_ns": 50_000, "loaded_kernel_rtt_ns": 130_000}
        other = {"class": "different", "baseline_kernel_rtt_ns": 50_000}
        document = {"mode": "rtt", "kernel_rx_timestamps": True, "samples": [same, other]}

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "timing.json"
            other["loaded_kernel_rtt_ns"] = 3_000_000
            path.write_text(json.dumps(document), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "both classes"):
                estimator.load_lan_run(path)

            other["loaded_kernel_rtt_ns"] = 60_000
            path.write_text(json.dumps(document), encoding="utf-8")
            run = estimator.load_lan_run(path)

        self.assertEqual({"same": [80_000], "different": [10_000]}, run)


if __name__ == "__main__":
    unittest.main()
