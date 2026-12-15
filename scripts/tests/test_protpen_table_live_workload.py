import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import run_protpen_table_live_workload as live
from run_protpen_table_live_nic import FIELDS


class LiveWorkloadTests(unittest.TestCase):
    def test_checked_in_workloads_load(self):
        root = Path(__file__).resolve().parents[2]
        for name in ("cold-live-paced", "cold-live-burst", "client-pressure",
                     "penalty-live", "hot-live", "hot-live-8", "hot-live-16"):
            path = root / f"configs/cloudlab/mlx5/mitigations/protpen-table-{name}.yaml"
            with self.subTest(name=name):
                self.assertEqual(live.load_config(path)["victim_ip"], "10.77.0.1")

    def test_reconciles_sender_with_xdp_and_guard_drops(self):
        root = Path(__file__).resolve().parents[2]
        config = live.load_config(root / "configs/cloudlab/mlx5/mitigations/"
                                  "protpen-table-cold-live-paced.yaml")
        expected = live.load_limiter_config(root / "configs/cloudlab/mlx5/mitigations/"
                                             "protpen-table-live-limiter.yaml", "table16")
        stats = {field: 0 for field in live.PROTPEN_TABLE_STATS_FIELDS}
        before = {"program_id": 7, "interface": "eth1",
                  "maps": {"rl_stats": 1, "rl_queue_stats": 2, "rl_protpen_tst": 3},
                  "settings": {"limiter": {"rate_pps": 10, "burst": 10,
                                           "interval_ns": 100000000,
                                           "tolerance_ns": 900000000,
                                           "key_mode": 0, "map_mode": 1},
                               "validation": {"enabled": 0},
                               "table": {"buckets": 16, "ways": 4},
                               "state_max_entries": 512, "client_sources": []},
                  "memory": {"possible_cpus": 32,
                             "maps": [{"name": "rl_state", "type": "lru_hash",
                                       "flags": 2},
                                      {"name": "rl_protpen_tbl", "max_entries": 16}]},
                  "counters": {"rl_stats": {"0": dict.fromkeys(FIELDS, 0)},
                               "rl_queue_stats": {"0": dict.fromkeys(FIELDS, 0)},
                               "rl_protpen_tst": {"0": stats},
                               "rl_client_obs": {}}}
        counts = dict.fromkeys(FIELDS, 0)
        counts.update(rx=20000, passed=19801, dropped=199, new_entries=19801,
                      map_inserts=19801)
        after = {**before, "counters": {"rl_stats": {"0": counts},
                                       "rl_queue_stats": {"0": counts},
                                       "rl_protpen_tst": {"0": {
                                           **stats, "cold_miss_attempts": 20000,
                                           "guard_busy_drop": 199}},
                                       "rl_client_obs": {}}}
        tx = json.dumps({"sent": 20000, "duration_ms": 2000,
                         "workers": [{"sent": 20000, "duration_ms": 2000}]})
        with patch.object(live, "sender_interface", return_value="eth2"), \
                patch.object(live, "remote", side_effect=[json.dumps(before), tx,
                                                         json.dumps(after)]):
            report = live.run(config, expected, "victim", "sender", "/tmp/repository")
        self.assertEqual(report["xdp_ingress"], 20000)
        self.assertEqual(report["cold_guard_drop_fraction"], 199 / 20000)
        self.assertEqual(report["settings"]["table"]["buckets"], 16)
        with patch.object(live, "sender_interface", return_value="eth2"), \
                patch.object(live, "remote", return_value=json.dumps(before)) as remote:
            with self.assertRaisesRegex(ValueError, "attached limiter differs"):
                live.run(config, {**expected, "buckets": 64},
                         "victim", "sender", "/tmp/repository")
            self.assertEqual(remote.call_count, 1)
        incomplete = json.dumps({"sent": 20000, "duration_ms": 2000, "workers": []})
        with patch.object(live, "sender_interface", return_value="eth2"), \
                patch.object(live, "remote", side_effect=[json.dumps(before),
                                                         incomplete, json.dumps(after)]):
            with self.assertRaisesRegex(ValueError, "sender did not transmit"):
                live.run(config, expected, "victim", "sender", "/tmp/repository")


if __name__ == "__main__":
    unittest.main()
