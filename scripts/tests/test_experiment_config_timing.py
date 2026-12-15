#!/usr/bin/env python3

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import experiment_config
from test_experiment_config import defaults


def timing_trial(**timing):
    trial = defaults()
    del trial["verification"]
    del trial["network"]["blackhole_routes"]
    for key in ("warmup_packets", "retry_packets", "deadline_ms", "chaff"):
        del trial["traffic"][key]
    trial["limiter"]["target_source"] = "10.77.0.254"
    trial["traffic"].update(keys=1, packets_per_key=16, packet_size=64)
    trial["timing"] = {
        "trials": 128,
        "timeout_ms": 120,
        "anchor_timeout_ms": 120,
        "interval_ms": 5,
        "burst_destination_port": 1235,
        "seed": 800,
        "permutations": 100,
        "alpha": 0.01,
        "min_auc": 0.65,
        "expect_effect": False,
        "fresh_keys": True,
        **timing,
    }
    return trial


class TimingConfigurationTests(unittest.TestCase):
    def test_timing_trial_needs_no_attack_fields_and_routes_its_fresh_keys(self):
        trial = timing_trial(trials=400)
        trial["traffic"]["keys"] = 256

        experiment_config.validate_trial(trial)
        self.assertEqual(["10.100.0.0/15"], trial["network"]["blackhole_routes"])

    def test_blind_candidates_and_prefill_keys_route_their_seeded_network(self):
        trial = timing_trial(blind_candidates=True, seed=803, prefill_keys=640)
        experiment_config.validate_trial(trial)
        self.assertEqual(["10.103.0.0/16"], trial["network"]["blackhole_routes"])

        trial = timing_trial(blind_candidates=True, seed=803)
        trial["network"]["blackhole_routes"] = ["10.100.0.0/16"]
        with self.assertRaisesRegex(ValueError, "do not cover generated sources in 10.103.0.0/16"):
            experiment_config.validate_trial(trial)

    def test_timeouts_must_exceed_the_emulated_round_trip(self):
        # Attacker egress and ingress together emulate both path directions
        netem = {
            "attacker": {"delay_ms": 17, "jitter_us": 300},
            "attacker_ingress": {"delay_ms": 17, "jitter_us": 300},
        }
        trial = timing_trial(timeout_ms=36)
        trial["network"]["netem"] = netem
        with self.assertRaisesRegex(ValueError, "round trip bound of 36.4 ms"):
            experiment_config.validate_trial(trial)

        trial = timing_trial(timeout_ms=37)
        trial["network"]["netem"] = netem
        experiment_config.validate_trial(trial)
        self.assertEqual(100_000, trial["network"]["netem"]["attacker_ingress"]["limit_packets"])

    def test_background_load_routes_its_sources(self):
        trial = timing_trial(blind_candidates=True, seed=805, background_pps=100_000)
        experiment_config.validate_trial(trial)
        self.assertEqual(["10.101.0.0/16", "10.200.0.0/16"], trial["network"]["blackhole_routes"])

        trial = timing_trial(blind_candidates=True, seed=805, background_pps=100_000)
        trial["network"]["blackhole_routes"] = ["10.100.0.0/14"]
        with self.assertRaisesRegex(ValueError, "do not cover background sources"):
            experiment_config.validate_trial(trial)


if __name__ == "__main__":
    unittest.main()
