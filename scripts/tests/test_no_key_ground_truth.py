#!/usr/bin/env python3

import json
import random
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from no_key_ground_truth import RSS, ground_truth, summary_lines
from no_key_attack.blind_sweep import identity_digest
from no_key_attack.network_oracle import candidates
from no_key_attack.rss_class_model import nullspace, syndrome, tuple_vector

# Intel's IPv4 RSS verification vector, as in attacker/trafficgen/tests/test_rss.py
KEY = bytes.fromhex(
    "6d5a56da255b0ec24167253d43a38fb0d0ca2bcbae7b30b477cb2da38030f20c6a42b73bbeac01fa"
)


def write_rss(path, transform="none"):
    table = ",".join(str(i % 4) for i in range(128))
    path.write_text(f"key={KEY.hex(':')}\nindir={table}\nxfrm={transform}\n", encoding="ascii")


class GroundTruthTests(unittest.TestCase):
    def test_reference_vector_and_symmetric_transform(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "rss.conf"
            write_rss(path)
            rss = RSS(path)
            self.assertEqual(rss.hash(0x420995BB, 0xA18E6450, 2794, 1766), 0x51CCC178)
            self.assertEqual(rss.queue("66.9.149.187", 2794, "161.142.100.80", 1766), 0)
            self.assertEqual(rss.queue("161.142.100.80", 1766, "66.9.149.187", 2794), 2)

            write_rss(path, "symmetric-or-xor")
            rss = RSS(path)
            self.assertEqual(rss.queue("66.9.149.187", 2794, "161.142.100.80", 1766), 2)
            self.assertEqual(rss.queue("161.142.100.80", 1766, "66.9.149.187", 2794), 2)

    def test_exact_class_model_agrees_with_the_queues(self):
        with tempfile.TemporaryDirectory() as directory:
            trial = Path(directory)
            write_rss(trial / "rss.conf")
            rss = RSS(trial / "rss.conf")
            config = {
                "network": {"victim_experiment_ip": "10.77.0.1"},
                "limiter": {"target_source": "10.77.0.2"},
                "oracle": {"source_port": 50000, "destination_port": 1234},
            }
            (trial / "config.json").write_text(json.dumps(config), encoding="utf-8")

            rng = random.Random(3)
            flows = [
                {
                    "source": f"10.100.{rng.randrange(256)}.{rng.randrange(1, 255)}",
                    "source_port": rng.randrange(1024, 65536),
                    "destination_port": 1235,
                }
                for _ in range(400)
            ]
            target_queue = rss.queue("10.77.0.2", 50000, "10.77.0.1", 1234)
            same_queue = [
                flow
                for flow in flows
                if rss.queue(flow["source"], flow["source_port"], "10.77.0.1", 1235) == target_queue
            ]
            vectors = [tuple_vector(flow, "10.100.0.0/16") for flow in same_queue]
            masks = nullspace([vector ^ vectors[0] for vector in vectors])
            result = {
                "source_network": "10.100.0.0/16",
                "checkpoints": [
                    {
                        "model_checks": [
                            {
                                "status": "validated",
                                "masks": list(masks),
                                "destination_port": 1235,
                                "active_class": syndrome(vectors[0], masks),
                            }
                        ]
                    }
                ],
            }
            (trial / "class-model-result.json").write_text(json.dumps(result), encoding="utf-8")
            schedule = {"packet_sequence": [flow for flow in same_queue for _ in range(2)]}
            (trial / "class-model-schedule.json").write_text(json.dumps(schedule), encoding="utf-8")

            report = ground_truth(trial)

        self.assertEqual(len(masks), 2)
        model = report["class_models"][0]
        self.assertEqual(model["agreement"], 1.0)
        self.assertEqual(model["coarsening"], 1.0)
        self.assertEqual(model["target_queue_in_active_class"], 1.0)
        self.assertEqual(model["active_class_on_target_queue"], 1.0)
        self.assertEqual(report["class_schedule"]["flows"], len(same_queue))
        self.assertEqual(report["class_schedule"]["target_queue_fraction"], 1.0)
        self.assertIn(
            "  validated class model: 2 bits, agreement 1.00, coarsening 1.00, active class holds "
            "100% of the target queue and is 100% on it",
            summary_lines(report),
        )

    def test_blind_sets_are_rebuilt_and_counted_on_the_target_queue(self):
        with tempfile.TemporaryDirectory() as directory:
            trial = Path(directory)
            write_rss(trial / "rss.conf")
            rss = RSS(trial / "rss.conf")
            config = {
                "network": {"victim_experiment_ip": "10.77.0.1"},
                "limiter": {"target_source": "10.77.0.2", "entries_per_lru": 3},
                "oracle": {"source_port": 50000, "destination_port": 1234},
            }
            (trial / "config.json").write_text(json.dumps(config), encoding="utf-8")

            target_queue = rss.queue("10.77.0.2", 50000, "10.77.0.1", 1234)
            trials, hits = [], []
            for seed in range(1, 6):
                flows = candidates("10.100.0.0/16", 12, seed, 1235)
                hits.append(
                    sum(
                        rss.queue(f.source, f.source_port, "10.77.0.1", 1235) == target_queue
                        for f in flows
                    )
                )
                trials.append(
                    {
                        "count": 12,
                        "trial_seed": seed,
                        "identity_sha256": identity_digest(flows),
                        "admitted": hits[-1] >= 3,
                    }
                )
            sweep = {
                "source_network": "10.100.0.0/16",
                "oracle_settings": {"chaff_port": 1235},
                "trials": trials,
            }
            (trial / "blind-sweep.json").write_text(json.dumps(sweep), encoding="utf-8")
            entry = ground_truth(trial)["blind_sets"]["counts"][0]

            trials[0]["identity_sha256"] = "0" * 64
            (trial / "blind-sweep.json").write_text(json.dumps(sweep), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "rebuilt from their seeds"):
                ground_truth(trial)

        self.assertEqual(
            (min(hits), max(hits)),
            (entry["target_queue_flows"]["min"], entry["target_queue_flows"]["max"]),
        )
        self.assertEqual(sum(value >= 3 for value in hits), entry["trials_reaching_capacity"])
        self.assertEqual(0, entry["admitted_below_capacity"])


if __name__ == "__main__":
    unittest.main()
