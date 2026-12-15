import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import protpen_table_equal_memory as memory


class EqualMemoryTests(unittest.TestCase):
    def test_checked_in_comparison_loads(self):
        root = Path(__file__).resolve().parents[2]
        path = root / "configs/cloudlab/mlx5/mitigations/protpen-table-equal-memory.yaml"
        self.assertEqual(len(memory.load_config(path)["conditions"]), 4)

    def test_capture_counts_every_program_map(self):
        maps = {
            3: {
                "id": 3,
                "name": "rl_state",
                "type": "lru_hash",
                "flags": 2,
                "max_entries": 64,
                "bytes_key": 16,
                "bytes_value": 32,
                "bytes_memlock": 4096,
            },
            4: {
                "id": 4,
                "name": "rl_protpen_tbl",
                "type": "array",
                "flags": 0,
                "max_entries": 1,
                "bytes_key": 4,
                "bytes_value": 136,
                "bytes_memlock": 256,
            },
        }
        with (
            patch.object(
                memory, "bpftool", side_effect=[{"id": 2, "map_ids": [3, 4]}, maps[3], maps[4]]
            ),
            patch.object(memory, "possible_cpu_count", return_value=4),
        ):
            report = memory.capture(2)
        self.assertEqual(report["total_bytes_memlock"], 4352)
        self.assertEqual(len(report["maps"]), 2)

    def test_comparison_checks_budget_and_local_capacity(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name, charge in (("lru", 1000), ("table", 1050)):
                (root / f"{name}.json").write_text(
                    json.dumps(
                        {
                            "version": 1,
                            "kind": "bpf-map-memory",
                            "program_id": 2,
                            "possible_cpus": 4,
                            "total_bytes_memlock": charge,
                            "maps": [
                                {
                                    "id": 3,
                                    "name": "rl_state",
                                    "flags": 2,
                                    "max_entries": 64,
                                    "bytes_memlock": charge,
                                }
                            ],
                        }
                    )
                )

            document = {
                "version": 1,
                "kind": "protpen-table-equal-memory",
                "maximum_deviation_percent": 5,
                "conditions": [
                    {"name": name, "report": f"{name}.json", "active_cpus": 2}
                    for name in ("lru", "table")
                ],
            }

            report = memory.compare(document, root)
            self.assertTrue(report["within_budget"])
            self.assertEqual(report["conditions"][0]["effective_active_capacity"], 32)

            document["maximum_deviation_percent"] = 4
            self.assertFalse(memory.compare(document, root)["within_budget"])
