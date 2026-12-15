#!/usr/bin/env python3
"""Runs wan_echo_server on the loopback interface."""

import json
import socket
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

SERVER = Path(__file__).resolve().parents[1] / "wan_echo_server"
HEADER = struct.Struct("!IIIHHQQ")
RECORD = struct.Struct("=IIHHHHQ")
MAGIC = 0x57414E54
LOADED = 2
CHAFF = 3


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def packet(trial, kind, index=0):
    return HEADER.pack(MAGIC, 9, trial, kind, index, 0, 0)


@unittest.skipUnless(SERVER.exists(), "build wan_echo_server with make first")
class EchoServerTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.log = Path(temporary.name) / "server.log"

        self.client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.client.bind(("127.0.0.1", 0))
        self.client.settimeout(2)
        self.addCleanup(self.client.close)

    def start(self, allowed):
        self.echo_port = free_port()
        self.chaff_port = free_port()
        command = [str(SERVER), "--allow", allowed, "--bind", "127.0.0.1", "--log", str(self.log)]
        command += ["--echo-port", str(self.echo_port), "--chaff-port", str(self.chaff_port)]

        self.server = subprocess.Popen(command, stderr=subprocess.PIPE, text=True)
        self.addCleanup(self.server.kill)

        # The server reports its ports once both sockets are bound
        self.assertIn("echo on port", self.server.stderr.readline())

    def stop(self):
        self.server.terminate()
        self.server.wait(timeout=5)
        self.server.stderr.close()

        text = Path(f"{self.log}.json").read_text(encoding="utf-8")
        metadata = json.loads(text)
        self.assertEqual(json.dumps(metadata, indent=2) + "\n", text)

        data = self.log.read_bytes()
        records = [RECORD.unpack_from(data, offset) for offset in range(0, len(data), RECORD.size)]
        return metadata, records

    def test_echoes_probes_with_server_times_and_logs_chaff(self):
        self.start("127.0.0.1")

        self.client.sendto(packet(7, CHAFF, 5), ("127.0.0.1", self.chaff_port))
        self.client.sendto(packet(7, LOADED), ("127.0.0.1", self.echo_port))
        reply = HEADER.unpack(self.client.recv(2048))

        self.assertEqual((MAGIC, 9, 7, LOADED, 0), reply[:5])
        self.assertGreater(reply[5], 0)
        self.assertGreaterEqual(reply[6], reply[5])

        metadata, records = self.stop()
        self.assertEqual("interrupted", metadata["status"])
        self.assertEqual(1, metadata["counts"]["echoed"])
        self.assertEqual(1, metadata["counts"]["chaff_logged"])

        # Kind, index and flags of each record, flag 1 marks an echoed probe
        self.assertEqual({(CHAFF, 5, 0), (LOADED, 0, 1)}, {(r[2], r[3], r[5]) for r in records})

    def test_ignores_sources_that_are_not_allowed(self):
        self.start("192.0.2.1")

        self.client.sendto(packet(1, LOADED), ("127.0.0.1", self.echo_port))
        self.client.settimeout(0.3)
        with self.assertRaises(socket.timeout):
            self.client.recv(2048)

        metadata, records = self.stop()
        self.assertEqual(1, metadata["counts"]["rejected_source"])
        self.assertEqual(0, metadata["counts"]["echoed"])
        self.assertEqual([], records)


if __name__ == "__main__":
    unittest.main()
