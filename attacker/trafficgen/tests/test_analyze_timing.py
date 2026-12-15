#!/usr/bin/env python3

import unittest

import analyze_timing


def sample(trial, label, baseline, loaded):
    return {
        "trial": trial,
        "class": label,
        "burst_queue": 0 if label == "same" else 1,
        "baseline_received": baseline is not None,
        "loaded_received": loaded is not None,
        "baseline_rtt_ns": baseline,
        "loaded_rtt_ns": loaded,
    }


class TimingAnalysisTests(unittest.TestCase):
    def test_preserves_blind_candidate_metadata(self):
        samples = [
            sample(0, "same", 100_000, 110_000),
            sample(1, "different", 100_000, 120_000),
        ]
        report = analyze_timing.analyze(
            {
                "schema_version": 3,
                "mode": "rtt",
                "blind_candidates": True,
                "probe_queue": 0,
                "comparison_queue": 0xFFFFFFFF,
                "comparison_queues": [],
                "burst_packets": 8,
                "samples": samples,
            },
            permutations=9,
            seed=1,
        )

        self.assertTrue(report["blind_candidates"])

    def test_paired_trials_use_within_block_differences(self):
        samples = []
        for block in range(20):
            same = sample(2 * block, "same", 100_000, 300_000 + block)
            different = sample(2 * block + 1, "different", 100_000, 110_000 + block)
            samples.extend((same, different) if block % 2 == 0 else (different, same))
        report = analyze_timing.analyze(
            {
                "schema_version": 3,
                "mode": "rtt",
                "paired_trials": True,
                "probe_queue": 0,
                "comparison_queue": 1,
                "burst_packets": 256,
                "samples": samples,
            },
            permutations=999,
            seed=1,
        )
        self.assertEqual(20, report["paired"]["valid_blocks"])
        self.assertEqual(190.0, report["paired"]["median_latency_difference_us"])
        self.assertEqual(1.0, report["paired"]["latency_superiority"])
        self.assertTrue(report["effect_detected"])

    def test_paired_detection_rejects_between_block_drift(self):
        samples = []
        for block in range(20):
            baseline = 100_000
            loaded = baseline + block * 100_000
            samples.extend(
                (
                    sample(2 * block, "same", baseline, loaded),
                    sample(2 * block + 1, "different", baseline, loaded),
                )
            )
        report = analyze_timing.analyze(
            {
                "schema_version": 3,
                "mode": "rtt",
                "paired_trials": True,
                "probe_queue": 0,
                "comparison_queue": 1,
                "burst_packets": 256,
                "samples": samples,
            },
            permutations=999,
            seed=1,
        )
        self.assertEqual(0.0, report["paired"]["median_latency_difference_us"])
        self.assertFalse(report["effect_detected"])

    def test_multiple_rtt_probes_use_per_trial_median_and_packet_loss(self):
        samples = []
        for trial in range(40):
            label = "same" if trial < 20 else "different"
            loaded = (
                [300_000, 320_000, None, 310_000]
                if label == "same"
                else [110_000, 120_000, 115_000, 118_000]
            )

            row = sample(
                trial, label, 100_000, next((value for value in loaded if value is not None), None)
            )
            row["loaded_probes"] = [
                {"sequence": index + 1, "received": value is not None, "rtt_ns": value}
                for index, value in enumerate(loaded)
            ]
            samples.append(row)

        report = analyze_timing.analyze(
            {
                "schema_version": 3,
                "mode": "rtt",
                "probe_queue": 0,
                "comparison_queue": 1,
                "burst_packets": 1024,
                "packet_size": 1400,
                "samples": samples,
            },
            permutations=999,
            seed=1,
        )

        self.assertEqual(80, report["same_queue"]["loaded_probes"])
        self.assertEqual(0.25, report["same_queue"]["loaded_loss_rate"])
        self.assertEqual(1.0, report["auc_same_greater"])
        self.assertTrue(report["effect_detected"])

    def kernel_document(self):
        samples = []
        for trial in range(20):
            label = "same" if trial % 2 == 0 else "different"
            entry = sample(trial, label, 100_000, 400_000)
            # The user RTT includes the second half of the burst for every class.
            # Only the kernel timestamps separate the classes.
            entry["baseline_kernel_rtt_ns"] = 90_000
            entry["loaded_kernel_rtt_ns"] = 150_000 if label == "same" else 95_000
            samples.append(entry)
        return {
            "schema_version": 4,
            "kernel_rx_timestamps": True,
            "mode": "rtt",
            "blind_candidates": True,
            "probe_queue": 0,
            "comparison_queue": 0xFFFFFFFF,
            "comparison_queues": [],
            "burst_packets": 8,
            "order_seed": 7,
            "samples": samples,
        }

    def test_kernel_source_uses_kernel_receive_timestamps(self):
        report = analyze_timing.analyze(
            self.kernel_document(), permutations=99, seed=1, rtt_source="kernel"
        )

        self.assertEqual("kernel", report["rtt_source"])
        self.assertEqual(55.0, report["median_effect_us"])
        self.assertEqual(90.0, report["median_baseline_rtt_us"])
        self.assertEqual(7, report["order_seed"])
        self.assertEqual("user", report["alternate_rtt"]["rtt_source"])
        self.assertEqual(0.0, report["alternate_rtt"]["median_effect_us"])

    def test_kernel_source_uses_each_loaded_probe_kernel_rtt(self):
        document = self.kernel_document()
        for entry in document["samples"]:
            kernel = [150_000, 170_000, 160_000] if entry["class"] == "same" else [95_000] * 3
            entry["loaded_probes"] = [
                {"sequence": index, "received": True, "rtt_ns": 400_000, "kernel_rtt_ns": value}
                for index, value in enumerate(kernel)
            ]
        report = analyze_timing.analyze(document, permutations=99, seed=1, rtt_source="kernel")
        self.assertEqual(65.0, report["median_effect_us"])

        document["samples"][0]["loaded_probes"][1]["kernel_rtt_ns"] = None
        with self.assertRaisesRegex(ValueError, "loaded probe has no kernel"):
            analyze_timing.analyze(document, permutations=99, seed=1, rtt_source="kernel")

    def test_user_source_reports_kernel_comparison_when_available(self):
        report = analyze_timing.analyze(self.kernel_document(), permutations=99, seed=1)

        self.assertEqual("user", report["rtt_source"])
        self.assertEqual(55.0, report["alternate_rtt"]["median_effect_us"])
        self.assertEqual(90.0, report["alternate_rtt"]["median_baseline_rtt_us"])

    def test_kernel_source_requires_kernel_timestamps(self):
        document = self.kernel_document()
        document["schema_version"] = 3
        with self.assertRaisesRegex(ValueError, "no kernel receive timestamps"):
            analyze_timing.analyze(document, permutations=9, rtt_source="kernel")

        document = self.kernel_document()
        document["samples"][0]["loaded_kernel_rtt_ns"] = None
        with self.assertRaisesRegex(ValueError, "no kernel timestamp"):
            analyze_timing.analyze(document, permutations=9, rtt_source="kernel")

    def test_older_results_report_no_kernel_comparison(self):
        document = self.kernel_document()
        document["schema_version"] = 3
        del document["kernel_rx_timestamps"]
        report = analyze_timing.analyze(document, permutations=9, seed=1)
        self.assertIsNone(report["alternate_rtt"])


if __name__ == "__main__":
    unittest.main()
