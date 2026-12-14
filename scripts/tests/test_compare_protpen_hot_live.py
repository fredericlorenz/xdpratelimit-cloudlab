import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from compare_protpen_hot_live import compare


def pair():
    workload = {"profile": "probe", "keys": 1, "packets_per_key": 50000,
                "workers": 4}
    common = {"rate_pps": 10, "burst": 10, "interval_ns": 100000000,
              "tolerance_ns": 900000000, "key_mode": 0, "map_mode": 1,
              "sketch_rows": 0}
    base = {"kind": "protpen-table-live-workload", "configuration": workload,
            "interface": "eth1", "sent": 200000, "sender_pps": 500000,
            "xdp_ingress": 200000, "queues": {"0": {"rx": 100000},
                                               "1": {"rx": 100000}},
            "totals": {"rx": 200000, "bypassed": 0, "passed": 10,
                       "dropped": 199990, "sketch_rate_drop": 0},
            "memory": {"possible_cpus": 32, "total_bytes_memlock": 380736},
            "settings": {"program_variant": "table", "table": {"buckets": 16,
                                                               "ways": 4},
                         "limiter": common, "validation": {"enabled": 0},
                         "state_max_entries": 512, "client_sources": []},
            "protpen_table_stats": {"promotions": 1, "protected_pass": 0,
                                     "protected_drop": 199989}}
    table, sketch = base, copy.deepcopy(base)
    sketch["settings"]["program_variant"] = "sketch"
    sketch["settings"]["table"]["buckets"] = 0
    sketch["settings"]["limiter"]["sketch_rows"] = 3
    sketch["settings"]["limiter"]["sketch_columns"] = 64
    sketch["memory"]["total_bytes_memlock"] = 380992
    sketch["totals"]["sketch_misses"] = 1
    sketch["protpen_table_stats"] = None
    return table, sketch


class PairTests(unittest.TestCase):
    def test_matched_pair(self):
        table, sketch = pair()
        result = compare(table, sketch)
        self.assertEqual(result["sent_per_run"], 200000)
        self.assertEqual(result["rx_queues"], ["0", "1"])

    def test_rejects_mismatched_load_or_inactive_table(self):
        table, sketch = pair()
        sketch["queues"]["0"]["rx"] = 80000
        sketch["queues"]["1"]["rx"] = 120000
        with self.assertRaisesRegex(ValueError, "RX queue distribution"):
            compare(table, sketch)
        table, sketch = pair()
        table["protpen_table_stats"]["promotions"] = 0
        with self.assertRaisesRegex(ValueError, "penalty paths"):
            compare(table, sketch)


if __name__ == "__main__":
    unittest.main()
