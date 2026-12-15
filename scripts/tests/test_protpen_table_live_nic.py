import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import run_protpen_table_live_nic as live


class LiveNicTests(unittest.TestCase):
    def test_checked_in_configuration_loads(self):
        root = Path(__file__).resolve().parents[2]
        path = root / "configs/cloudlab/mlx5/mitigations/protpen-table-live-nic.yaml"
        self.assertEqual(live.load_config(path)["duration_seconds"], 60)
        limiter = root / "configs/cloudlab/mlx5/mitigations/protpen-table-live-limiter.yaml"
        expected = live.load_limiter_config(limiter, "table16")

        report = {
            "settings": {
                "limiter": {
                    "rate_pps": 10,
                    "burst": 10,
                    "interval_ns": 100000000,
                    "tolerance_ns": 900000000,
                    "key_mode": 0,
                    "map_mode": 1,
                },
                "validation": {"enabled": 0},
                "table": {"buckets": 16, "ways": 4},
                "state_max_entries": 512,
                "client_sources": [],
            },
            "memory": {
                "possible_cpus": 32,
                "maps": [
                    {"name": "rl_state", "type": "lru_hash", "flags": 2},
                    {"name": "rl_protpen_tbl", "max_entries": 16},
                ],
            },
        }

        live.verify_limiter(report, expected)
        report["settings"]["table"]["buckets"] = 64
        with self.assertRaisesRegex(ValueError, "attached limiter differs"):
            live.verify_limiter(report, expected)

    def test_sketch_client_condition_requires_sketch_program_and_dimensions(self):
        root = Path(__file__).resolve().parents[2]
        path = root / "configs/cloudlab/mlx5/mitigations/protpen-table-live-limiter.yaml"
        expected = live.load_limiter_config(path, "clients-sketch")
        self.assertEqual((expected["sketch_rows"], expected["sketch_columns"]), (3, 64))

        report = {
            "settings": {
                "limiter": {
                    "rate_pps": 10,
                    "burst": 10,
                    "interval_ns": 100000000,
                    "tolerance_ns": 900000000,
                    "key_mode": 0,
                    "map_mode": 1,
                    "sketch_rows": 3,
                    "sketch_columns": 64,
                    "sketch_seed": 1,
                },
                "validation": {"enabled": 0},
                "table": {"buckets": 0, "ways": 4},
                "state_max_entries": 512,
                "program_variant": "sketch",
                "client_sources": expected["client_sources"],
            },
            "memory": {
                "possible_cpus": 32,
                "maps": [
                    {"name": "rl_state", "type": "lru_hash", "flags": 2},
                    {"name": "rl_sketch_tat", "max_entries": 192},
                    {"name": "rl_sketch_guard", "max_entries": 64},
                ],
            },
        }

        live.verify_limiter(report, expected)
        report["memory"]["maps"][1]["max_entries"] = 128
        with self.assertRaisesRegex(ValueError, "attached limiter differs"):
            live.verify_limiter(report, expected)

    def test_passive_sample_checks_packet_accounting(self):
        def values(rx):
            return {field: rx if field in ("rx", "passed") else 0 for field in live.FIELDS}

        before = {"rl_stats": {0: values(0)}, "rl_queue_stats": {0: values(0)}, "rl_client_obs": {}}
        after = {
            "rl_stats": {0: values(100)},
            "rl_queue_stats": {0: values(100)},
            "rl_client_obs": {},
        }
        document = {
            "version": 1,
            "kind": "protpen-table-live-nic",
            "victim_experiment_ip": "10.77.0.1",
            "duration_seconds": 1,
            "minimum_rx_packets": 100,
        }
        shared = {"program_id": 7, "interface": "eth1", "maps": {}, "settings": {}, "memory": {}}
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / "ready"
            with (
                patch.object(
                    live,
                    "capture_once",
                    side_effect=[{**shared, "counters": before}, {**shared, "counters": after}],
                ),
                patch.object(
                    live.time, "sleep", side_effect=lambda _: self.assertTrue(marker.exists())
                ),
                patch.object(live.time, "monotonic_ns", side_effect=[0, 1000000000]),
            ):
                result = live.run(document, ready_file=marker)
            self.assertFalse(marker.exists())
        self.assertEqual(result["sample_window_rx_packets_per_second"], 100)
        self.assertEqual(result["totals"]["passed"], 100)
