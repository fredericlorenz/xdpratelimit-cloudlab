#!/usr/bin/env python3

import hashlib
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import run_protpen_client_study as study

NODE_ROOT = study.ROOT


def lf_bytes(path):
    return (NODE_ROOT / path).read_bytes().replace(b"\r\n", b"\n")


class FakeNodes:
    def __init__(self, commits=None, dirty=None, changed=None):
        self.commits = commits or {"cl-victim": "abc", "cl-sender": "abc"}
        self.dirty = dirty or {}
        self.changed = changed or {}

    def ssh(self, host, *arguments, check=True, timeout=180, cwd=None):
        if arguments[-1] == "--untracked-files=no":
            stdout = self.dirty.get(host, "")
        elif arguments[-1] == "HEAD":
            stdout = self.commits[host] + "\n"
        else:
            # Answer like sha256sum on an LF checkout of this repository
            lines = []
            for path in arguments[1:]:
                digest = hashlib.sha256(lf_bytes(path)).hexdigest()
                if self.changed.get(host) == path:
                    digest = "0" * 64
                lines.append(f"{digest}  {path}\n")
            stdout = "".join(lines)
        return SimpleNamespace(returncode=0, stdout=stdout, stderr="")


class ClientStudySourceTests(unittest.TestCase):
    def test_crlf_controller_matches_clean_lf_nodes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for path in study.STUDY_FILES:
                content = lf_bytes(path).replace(b"\n", b"\r\n")
                (root / path).parent.mkdir(parents=True, exist_ok=True)
                (root / path).write_bytes(content)

            with patch.object(study, "ROOT", root), patch.object(study, "ssh", FakeNodes().ssh):
                self.assertEqual(study.require_matching_sources(), "abc")

    def test_mismatches_are_rejected(self):
        cases = {
            "controller and cl-sender differ: scripts/protpen_table_clients.py": FakeNodes(
                changed={"cl-sender": "scripts/protpen_table_clients.py"}
            ),
            "cl-victim has uncommitted changes": FakeNodes(dirty={"cl-victim": " M file"}),
            "run different commits": FakeNodes(commits={"cl-victim": "abc", "cl-sender": "def"}),
        }
        for message, nodes in cases.items():
            with (
                self.subTest(message=message),
                patch.object(study, "ssh", nodes.ssh),
                self.assertRaisesRegex(ValueError, message),
            ):
                study.require_matching_sources()


if __name__ == "__main__":
    unittest.main()
