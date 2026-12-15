#!/usr/bin/env python3
"""Runs wan_burst_client against wan_echo_server on the loopback interface."""

import csv
import json
import socket
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SERVER = ROOT / "wan_echo_server"
CLIENT = ROOT / "wan_burst_client"


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@unittest.skipUnless(SERVER.exists() and CLIENT.exists(), "build the WAN tools with make first")
class BurstClientTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.ports = ["--echo-port", str(free_port()), "--chaff-port", str(free_port())]

        log = str(self.root / "server.log")
        command = [str(SERVER), "--allow", "127.0.0.1", "--bind", "127.0.0.1", "--log", log]
        self.server = subprocess.Popen(command + self.ports, stderr=subprocess.PIPE, text=True)
        self.addCleanup(self.server.kill)
        self.addCleanup(self.server.stderr.close)

        # The server reports its ports once both sockets are bound
        self.assertIn("echo on port", self.server.stderr.readline())

    def run_client(self, *options):
        prefix = self.root / "trace"
        command = [str(CLIENT), "--server", "127.0.0.1", "--output", str(prefix)]
        command += ["--trials", "5", "--chaff", "4", "--interval-us", "1000", "--drain-ms", "200"]
        subprocess.run(command + self.ports + list(options), check=True, capture_output=True)

        with open(f"{prefix}.csv", newline="", encoding="utf-8") as trace:
            rows = list(csv.DictReader(trace))
        metadata = json.loads(Path(f"{prefix}.json").read_text(encoding="utf-8"))
        return rows, metadata

    def test_records_every_probe_of_each_trial(self):
        rows, metadata = self.run_client()

        self.assertEqual(5, len(rows))
        for row in rows:
            for kind in ("waited", "baseline", "loaded"):
                sent = int(row[f"{kind}_sent_ns"])
                server_rx = int(row[f"{kind}_server_rx_ns"])
                self.assertLess(sent, int(row[f"{kind}_kernel_rx_ns"]))
                self.assertLessEqual(server_rx, int(row[f"{kind}_server_tx_ns"]))
            self.assertEqual("4", row["chaff_sent"])

        counts = metadata["counts"]
        self.assertEqual(5, counts["loaded_received"])
        self.assertEqual(20, counts["chaff_sent"])
        self.assertEqual(0, counts["stray_replies"])
        self.assertIsNone(metadata["settings"]["interface"])

    def test_without_waited_baseline_leaves_its_columns_empty(self):
        rows, metadata = self.run_client("--no-waited-baseline")

        self.assertEqual({""}, {row["waited_sent_ns"] for row in rows})
        self.assertFalse(metadata["settings"]["waited_baseline"])
        self.assertEqual(5, metadata["counts"]["baseline_received"])


if __name__ == "__main__":
    unittest.main()
