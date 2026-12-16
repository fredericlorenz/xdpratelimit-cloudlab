#!/usr/bin/env python3

import csv
import json
import tempfile
import unittest
from pathlib import Path

import rank_timing_candidates
import timing_candidates
import wan_noise
from rank_timing_candidates import RankingSettings
from wan_noise import WanNoise, add_wan_noise


def document(sources, repeat, labels=None):
    labels = labels or {}
    high_sources = set(sources[: len(sources) // 4])

    samples = []
    for index, source in enumerate(sources):
        same = labels.get(source, index < len(sources) // 4)
        delta = (100_000 if source in high_sources else 10_000) + repeat
        samples.append(
            {
                "candidate_source": source,
                "candidate_source_port": 20000 + index,
                "candidate_destination_port": 1235,
                "class": "same" if same else "different",
                "baseline_received": True,
                "baseline_rtt_ns": 50_000,
                "loaded_received": True,
                "loaded_rtt_ns": 50_000 + delta,
            }
        )

    return {
        "schema_version": 3,
        "mode": "rtt",
        "blind_candidates": True,
        "probe_queue": 2,
        "samples": samples,
    }


class RankTimingCandidatesTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)

    def tearDown(self):
        self.temporary.cleanup()

    def runs(self, prefix, sources, labels=None):
        paths = []
        for repeat in range(3):
            path = self.root / f"{prefix}-{repeat}.json"
            path.write_text(json.dumps(document(sources, repeat, labels)), encoding="utf-8")
            paths.append(path)

        return paths

    def test_ranks_disjoint_holdout_without_using_labels(self):
        training = self.runs("training", [f"10.1.0.{i}" for i in range(1, 9)])
        holdout_sources = [f"10.2.0.{i}" for i in range(1, 9)]
        holdout = self.runs("holdout", holdout_sources)

        report, schedule = rank_timing_candidates.analyze(
            training, holdout, 2, 2, RankingSettings(3, queue_count=4)
        )

        self.assertEqual(2, report["evaluator_only"]["holdout_selected_same_queue"])
        self.assertEqual(4, len(schedule["packet_sequence"]))
        self.assertNotIn("same_queue", report["attacker_visible"]["selected"][0])

    def test_rejects_nonidentical_repeated_pool(self):
        training = self.runs("training", [f"10.1.0.{i}" for i in range(1, 9)])
        changed = document([f"10.1.0.{i}" for i in range(2, 10)], 4)
        training[-1].write_text(json.dumps(changed), encoding="utf-8")

        with self.assertRaisesRegex(ValueError, "same candidate pool"):
            rank_timing_candidates.aggregate(training, RankingSettings(3))

    def test_queue_labels_do_not_change_attacker_selection(self):
        sources = [f"10.2.0.{i}" for i in range(1, 9)]
        training = self.runs("training", [f"10.1.0.{i}" for i in range(1, 9)])
        first = self.runs("first", sources)

        inverted = {source: index >= 2 for index, source in enumerate(sources)}
        second = self.runs("second", sources, inverted)

        first_report, _ = rank_timing_candidates.analyze(
            training, first, 2, 1, RankingSettings(3, queue_count=4)
        )
        second_report, _ = rank_timing_candidates.analyze(
            training, second, 2, 1, RankingSettings(3, queue_count=4)
        )

        self.assertEqual(first_report["attacker_visible"], second_report["attacker_visible"])

    def test_single_pool_ranks_without_rss_labels_or_queue_count(self):
        sources = [f"10.2.0.{i}" for i in range(1, 9)]
        paths = self.runs("unlabeled", sources)

        for path in paths:
            data = json.loads(path.read_text(encoding="utf-8"))
            data["probe_queue"] = 4294967295
            for sample in data["samples"]:
                sample["class"] = "unknown"
                sample["burst_queue"] = 4294967295
            path.write_text(json.dumps(data), encoding="utf-8")

        report, schedule = rank_timing_candidates.analyze([], paths, 2, 2, RankingSettings(3))

        self.assertEqual(4, len(schedule["packet_sequence"]))
        self.assertEqual(
            sources[:2], [row["source"] for row in report["attacker_visible"]["selected"]]
        )
        self.assertNotIn("evaluator_only", report)

    def test_kernel_delta_uses_median_of_answered_loaded_probes(self):
        sample = {
            "baseline_received": True,
            "baseline_kernel_rtt_ns": 40_000,
            "loaded_received": True,
            "loaded_kernel_rtt_ns": 60_000,
            "loaded_probes": [
                {"received": True, "kernel_rtt_ns": 60_000},
                {"received": False, "kernel_rtt_ns": None},
                {"received": True, "kernel_rtt_ns": 130_000},
                {"received": True, "kernel_rtt_ns": 90_000},
            ],
        }

        self.assertEqual(50_000, timing_candidates.latency_delta(sample, "kernel"))

        sample["loaded_probes"][2]["kernel_rtt_ns"] = None
        with self.assertRaisesRegex(ValueError, "incomplete loaded responses"):
            timing_candidates.latency_delta(sample, "kernel")

    def passes_run(self, name, deltas_by_source, passes, outliers=None):
        """One kernel-timestamped run file with sequential passes."""
        outliers = outliers or {}
        sources = list(deltas_by_source)

        samples = []
        trial = 0
        for pass_index in range(passes):
            # Shuffled order within each pass, as order_seed does
            order = sources[pass_index % 2 :: 2] + sources[1 - pass_index % 2 :: 2]

            for source in order:
                index = sources.index(source)
                delta = outliers.get((source, pass_index), deltas_by_source[source])
                samples.append(
                    {
                        "trial": trial,
                        "pass": pass_index,
                        "candidate_source": source,
                        "candidate_source_port": 20000 + index,
                        "candidate_destination_port": 1235,
                        "class": "same" if index < len(sources) // 4 else "different",
                        "baseline_received": True,
                        "baseline_rtt_ns": 50_000,
                        "baseline_kernel_rtt_ns": 40_000,
                        "loaded_received": True,
                        "loaded_rtt_ns": 50_000 + delta,
                        "loaded_kernel_rtt_ns": 40_000 + delta,
                    }
                )
                trial += 1

        path = self.root / f"{name}.json"
        path.write_text(
            json.dumps(
                {
                    "schema_version": 4,
                    "mode": "rtt",
                    "blind_candidates": True,
                    "kernel_rx_timestamps": True,
                    "probe_queue": 0,
                    "passes": passes,
                    "samples": samples,
                }
            ),
            encoding="utf-8",
        )

        return path

    def test_passes_in_one_run_count_as_repeated_observations(self):
        sources = [f"10.3.0.{i}" for i in range(1, 9)]
        deltas = {source: 90_000 if i < 2 else 5_000 for i, source in enumerate(sources)}
        path = self.passes_run("passes", deltas, passes=3)

        report, _ = rank_timing_candidates.analyze(
            [], [path], 2, 1, RankingSettings(3, rtt_source="kernel")
        )

        ranking = report["attacker_visible"]["ranking"]
        self.assertEqual(3, ranking["observations_per_candidate"])
        self.assertEqual(
            sources[:2], [row["source"] for row in report["attacker_visible"]["selected"]]
        )

        self.assertEqual(1.0, report["evaluator_only"]["selected_precision"])
        self.assertEqual(1.0, report["evaluator_only"]["auc_same_ranked_first"])
        self.assertIsNone(report["attacker_visible"]["top_set_jaccard"])

    def test_auto_direction_finds_a_faster_minority(self):
        sources = [f"10.4.0.{i}" for i in range(1, 9)]

        # Same-queue candidates come back faster, as with slow chaff and deep CPU idle states on
        # the victim
        deltas = {
            source: -40_000 if i < 2 else 100_000 + 3_000 * i for i, source in enumerate(sources)
        }
        path = self.passes_run("faster", deltas, passes=3)

        slower, _ = rank_timing_candidates.analyze(
            [], [path], 2, 1, RankingSettings(3, queue_count=4, rtt_source="kernel")
        )
        settings = RankingSettings(3, queue_count=4, rtt_source="kernel", direction="auto")
        auto, _ = rank_timing_candidates.analyze([], [path], 2, 1, settings)

        self.assertEqual(0.0, slower["evaluator_only"]["selected_precision"])

        ranking = auto["attacker_visible"]["ranking"]
        self.assertEqual("faster", ranking["direction"])
        self.assertEqual("faster", ranking["auto_direction"]["chosen"])
        self.assertEqual(
            sources[:2], [row["source"] for row in auto["attacker_visible"]["selected"]]
        )
        self.assertEqual(1.0, auto["evaluator_only"]["auc_same_ranked_first"])

    def test_median_aggregate_resists_single_outliers(self):
        sources = [f"10.5.0.{i}" for i in range(1, 9)]
        deltas = {source: 60_000 if i < 2 else 5_000 for i, source in enumerate(sources)}

        # One WAN-like spike of 5 ms on two different-queue candidates
        outliers = {(sources[5], 1): 5_000_000, (sources[6], 2): 5_000_000}
        path = self.passes_run("outliers", deltas, passes=5, outliers=outliers)

        median, _ = rank_timing_candidates.analyze(
            [], [path], 2, 1, RankingSettings(3, rtt_source="kernel")
        )
        mean, _ = rank_timing_candidates.analyze(
            [], [path], 2, 1, RankingSettings(3, rtt_source="kernel", method="mean")
        )

        self.assertEqual(1.0, median["evaluator_only"]["selected_precision"])
        self.assertEqual(0.0, mean["evaluator_only"]["selected_precision"])
        self.assertIn("mean_delta_us", mean["attacker_visible"]["selected"][0])

    def test_random_control_draws_a_reproducible_set_from_the_same_pool(self):
        sources = [f"10.2.0.{i}" for i in range(1, 9)]
        paths = self.runs("random", sources)

        report, schedule = rank_timing_candidates.analyze(
            [], paths, 3, 2, RankingSettings(3), random_seed=4
        )
        again, _ = rank_timing_candidates.analyze(
            [], paths, 3, 2, RankingSettings(3), random_seed=4
        )

        selected = [row["source"] for row in report["attacker_visible"]["selected"]]
        self.assertEqual("random", report["attacker_visible"]["selection"])
        self.assertEqual(selected, [row["source"] for row in again["attacker_visible"]["selected"]])
        self.assertLessEqual(set(selected), set(sources))
        self.assertEqual("blind-rtt-random-pool", schedule["name"])
        self.assertEqual(6, len(schedule["packet_sequence"]))

    def test_command_line_writes_report_and_schedule(self):
        sources = [f"10.8.0.{i}" for i in range(1, 9)]
        deltas = {source: 300_000 if i < 2 else 0 for i, source in enumerate(sources)}
        run = self.passes_run("cli", deltas, passes=3)
        output = self.root / "report.json"
        schedule = self.root / "schedule.json"

        options = "--queue-count 4 --selected-count 2 --minimum-repeats 3 --packets-per-key 2"
        options += " --rtt-source kernel --direction auto"
        paths = ["--holdout", str(run), "--output", str(output), "--schedule-output", str(schedule)]
        status = rank_timing_candidates.main(paths + options.split())

        self.assertEqual(0, status)

        report = json.loads(output.read_text(encoding="utf-8"))
        self.assertEqual(1.0, report["evaluator_only"]["selected_precision"])

        sequence = json.loads(schedule.read_text(encoding="utf-8"))["packet_sequence"]
        self.assertEqual(4, len(sequence))

    def write_wan_trace(self, deltas_ns):
        """A wan_burst_client trace whose waited-baseline deltas are the given values."""
        rows = []
        for trial, delta in enumerate(deltas_ns):
            start = 1_000_000_000 + trial * 5_000_000
            row = {"trial": trial, "start_offset_ns": trial * 5_000_000}
            for kind, offset, rtt in (("waited", 0, 25_000), ("loaded", 30_000, 25_000 + delta)):
                sent = start + offset
                row[f"{kind}_sent_ns"] = sent
                row[f"{kind}_kernel_rx_ns"] = sent + rtt
                row[f"{kind}_server_rx_ns"] = sent + 12_000
                row[f"{kind}_server_tx_ns"] = sent + 12_010
            rows.append(row)

        prefix = self.root / "trace"
        columns = wan_noise.wan_tools().CSV_COLUMNS
        with open(f"{prefix}.csv", "w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=columns)
            writer.writeheader()
            writer.writerows(rows)

        metadata = {"kind": "wan-burst-trace", "label": "fake-wan"}
        Path(f"{prefix}.json").write_text(json.dumps(metadata), encoding="utf-8")
        return Path(f"{prefix}.csv")

    def test_wan_noise_follows_measurement_order_and_drops_lost_values(self):
        sources = [f"10.6.0.{i}" for i in range(1, 5)]
        path = self.passes_run("wan", dict.fromkeys(sources, 0), passes=2)
        runs = timing_candidates.load_pool([path], "kernel")

        # Trial t receives the noise 1000 * (t + 1) and the value for trial 3 is lost
        series = [1000 * (trial + 1) for trial in range(8)]
        series[3] = None
        trace = {"label": "fake", "sha256": "0" * 64, "series": series}
        noisy, report = add_wan_noise(runs, WanNoise([trace], "waited"))

        self.assertEqual(0, report["start_trial"])
        self.assertEqual(1, report["lost_observations"])

        observed = {}
        for row in noisy[0][1].values():
            observed.update(row["observations"])
        self.assertEqual({trial: 1000 * (trial + 1) for trial in range(8) if trial != 3}, observed)

    def test_command_line_adds_wan_noise_from_a_trace(self):
        sources = [f"10.8.0.{i}" for i in range(1, 9)]
        deltas = {source: 300_000 if i < 2 else 0 for i, source in enumerate(sources)}
        run = self.passes_run("cli", deltas, passes=3)
        trace = self.write_wan_trace([(-1) ** trial * 20_000 for trial in range(40)])
        output = self.root / "report.json"
        schedule = self.root / "schedule.json"

        options = "--selected-count 2 --minimum-repeats 3 --rtt-source kernel --wan-seed 1"
        paths = ["--holdout", str(run), "--wan-trace", str(trace)]
        paths += ["--output", str(output), "--schedule-output", str(schedule)]
        status = rank_timing_candidates.main(paths + options.split())

        self.assertEqual(0, status)

        report = json.loads(output.read_text(encoding="utf-8"))
        noise = report["attacker_visible"]["ranking"]["simulated_wan_noise"]
        self.assertEqual("fake-wan", noise["trace"])
        self.assertEqual(24, noise["observations"])
        self.assertEqual(1.0, report["evaluator_only"]["selected_precision"])


if __name__ == "__main__":
    unittest.main()
