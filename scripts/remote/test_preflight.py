"""Regression tests for controller and remote artifact hashing."""

import tempfile
import unittest
from pathlib import Path

from preflight import artifact_sha256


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


if __name__ == "__main__":
    unittest.main()
