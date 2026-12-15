"""Regression tests for controller and remote artifact hashing."""

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "remote"))
from preflight import artifact_sha256, cpu_list_count, no_key_files


class ArtifactHashTests(unittest.TestCase):
    def test_text_hash_ignores_line_endings(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "artifact"
            path.write_bytes(b"first\nsecond\n")
            lf_hash = artifact_sha256(path, binary=False)
            path.write_bytes(b"first\r\nsecond\r\n")
            self.assertEqual(artifact_sha256(path, binary=False), lf_hash)

    def test_binary_hash_preserves_line_endings(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "artifact"
            path.write_bytes(b"first\nsecond\n")
            lf_hash = artifact_sha256(path, binary=True)
            path.write_bytes(b"first\r\nsecond\r\n")
            self.assertNotEqual(artifact_sha256(path, binary=True), lf_hash)


class CpuListTests(unittest.TestCase):
    def test_counts_ranges_and_individual_cpus(self):
        self.assertEqual(32, cpu_list_count("0-31\n"))
        self.assertEqual(5, cpu_list_count("0-2,8,10"))

    def test_rejects_reversed_range(self):
        with self.assertRaises(ValueError):
            cpu_list_count("3-1")


class NoKeyFileTests(unittest.TestCase):
    def test_discovers_entrypoint_and_stage_modules(self):
        with tempfile.TemporaryDirectory() as directory:
            repository = Path(directory)
            stages = repository / "attacker/trafficgen/no_key_attack"
            stages.mkdir(parents=True)
            (repository / "attacker/trafficgen/no_key.py").touch()
            (stages / "rank.py").touch()
            (stages / "direct.py").touch()

            self.assertEqual(
                [
                    "attacker/trafficgen/no_key.py",
                    "attacker/trafficgen/no_key_attack/direct.py",
                    "attacker/trafficgen/no_key_attack/rank.py",
                ],
                no_key_files(repository),
            )


if __name__ == "__main__":
    unittest.main()
