"""Packet accounting checks for timing-oracle trials, without loading BPF programs."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from verify_timing import evaluate


def evidence(packets_by_queue):
    """Victim counters where each queue runs on the CPU with the same number."""

    def entry(key, cpu, packets):
        return {"key": key, "values": [{"cpu": cpu, "value": {"passed": packets, "dropped": 0}}]}

    queues = [entry(queue, queue, packets) for queue, packets in packets_by_queue.items()]
    totals = [entry(0, queue, packets) for queue, packets in packets_by_queue.items()]
    return {
        "schema_version": 2,
        "maps": {"rl_queue_stats": {"entries": queues}, "rl_stats": {"entries": totals}},
    }


def summary(**fields):
    document = {
        "schema_version": 4,
        "mode": "rtt",
        "fresh_keys": False,
        "paired_trials": False,
        "blind_candidates": False,
        "probe_queue": 1,
        "comparison_queue": 2,
        "comparison_queues": [2, 3],
        "trials": 4,
        "burst_packets": 16,
        "warmup_packets": 5,
        "probe_packets_per_trial": 2,
        "passes": 1,
        "prefill_keys": 0,
        "prefill_packets_sent": 0,
        "prefill_queue_packets": {},
        "samples": [
            {"trial": trial, "candidate_index": 0, "class": label, "burst_queue": queue}
            for trial, (label, queue) in enumerate(
                (("same", 1), ("different", 2), ("same", 1), ("different", 3))
            )
        ],
    }
    document.update(fields)
    return document


def blind_summary():
    """Three fresh candidates in shuffled order after a seven-key map prefill."""
    samples = []
    for trial, (index, queue) in enumerate(((2, 1), (0, 2), (1, 3))):
        samples.append(
            {
                "trial": trial,
                "candidate_index": index,
                "class": "same" if queue == 1 else "different",
                "burst_queue": queue,
                "candidate_source": f"10.100.0.{index + 1}",
                "candidate_source_port": 10001 + index,
                "candidate_destination_port": 1235,
            }
        )
    return summary(
        blind_candidates=True,
        fresh_keys=True,
        comparison_queue=0xFFFFFFFF,
        comparison_queues=[],
        trials=3,
        probe_packets_per_trial=3,
        prefill_keys=7,
        prefill_packets_sent=7,
        prefill_queue_packets={"1": 3, "2": 2, "0": 2},
        samples=samples,
    )


BLIND_PACKETS = {0: 2, 1: 33, 2: 18, 3: 16}


class TimingVerificationTests(unittest.TestCase):
    def test_accepts_exact_accounting_across_comparison_queues(self):
        # Probe queue: 5 warmup packets, 2 probes per trial and two 16-packet bursts
        report = evaluate(summary(), evidence({1: 45, 2: 16, 3: 16}))

        self.assertTrue(report["valid"], report["failures"])
        self.assertEqual(77, report["expected_ipv4_packets"])

    def test_rejects_packets_on_an_unpredicted_queue(self):
        report = evaluate(summary(), evidence({0: 45, 2: 16, 3: 16}))

        self.assertFalse(report["valid"])
        self.assertIn(
            "observed packets reached a queue not predicted by the timing labels",
            report["failures"],
        )

    def test_accounts_blind_candidates_and_map_prefill(self):
        report = evaluate(blind_summary(), evidence(BLIND_PACKETS))

        self.assertTrue(report["valid"], report["failures"])
        self.assertEqual(69, report["expected_ipv4_packets"])

    def test_passes_measure_each_candidate_once_per_pass(self):
        message = "timing candidate order is not a permutation of the candidate pool"
        document = blind_summary()
        document["passes"] = 3
        for sample in document["samples"]:
            sample["candidate_index"] = 0
        self.assertNotIn(message, evaluate(document, evidence(BLIND_PACKETS))["failures"])

        document["samples"][2]["candidate_index"] = 1
        self.assertIn(message, evaluate(document, evidence(BLIND_PACKETS))["failures"])

    def test_background_load_adds_its_packets_to_each_queue(self):
        # Three background sources with four packets each, two of them on queue 2
        background = {
            "flows": 3,
            "packets_per_flow": 4,
            "predicted_queues": [2, 0, 2],
            "intended": 12,
            "sent": 12,
        }
        counts = {0: 6, 1: 33, 2: 26, 3: 16}

        report = evaluate(blind_summary(), evidence(counts), background)

        self.assertTrue(report["valid"], report["failures"])
        self.assertEqual(12, report["background_packets"])

    def test_nic_counters_allow_unrelated_frames_but_not_a_short_queue(self):
        before = {"interface": "eth1", "rx_queue_packets": {str(q): 100 for q in range(4)}}

        def after(counts):
            packets = {str(queue): 100 + counts.get(queue, 0) for queue in range(4)}
            return {"interface": "eth1", "rx_queue_packets": packets}

        # Two ARP frames on queue 0 come on top of the timing traffic
        counts = {**BLIND_PACKETS, 0: BLIND_PACKETS[0] + 2}
        report = evaluate(blind_summary(), nic=(before, after(counts)))
        self.assertTrue(report["valid"], report["failures"])
        self.assertEqual("nic", report["packet_counters"])

        # A candidate burst counted on queue 2 instead of queue 1
        counts = {**BLIND_PACKETS, 1: BLIND_PACKETS[1] - 16, 2: BLIND_PACKETS[2] + 16}
        report = evaluate(blind_summary(), nic=(before, after(counts)))
        self.assertIn(
            "a predicted queue received fewer packets than the timing sender sent",
            report["failures"],
        )


if __name__ == "__main__":
    unittest.main()
