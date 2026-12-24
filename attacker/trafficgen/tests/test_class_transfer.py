#!/usr/bin/env python3

import json
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

from no_key_attack.class_transfer import fingerprint, replay_size, transfer_port
from no_key_attack.network_oracle import ChaffTuple
from no_key_attack.oracle_profile import DEFAULTS


def class_sets():
    return {
        index: [ChaffTuple(f"10.100.{index}.{key + 1}", 20000 + key, 1235) for key in range(2)]
        for index in range(4)
    }


class TransferOracle:
    def __init__(self, flows, admitting_classes, replay_admissions=()):
        self.settings = types.SimpleNamespace(
            **{**DEFAULTS, "source_port": 50002, "chaff_packets_per_key": 2}
        )
        self.classes = {id(flows[index]): index for index in flows}
        self.admitting = set(admitting_classes)
        self.replay_admissions = iter(replay_admissions)
        self.sent_packets = 0
        self.closed = False
        self.clock = 1_000_000_000

    def trial(self, flows, _label):
        return self.classes[id(flows)] in self.admitting

    def flush(self):
        pass

    def target_blocked(self, _count, phase, _first_admitted):
        self.clock += 1_000_000
        return self.clock, phase + 1

    def send_chaff(self, sequence):
        self.sent_packets += len(sequence)

    def target_probe(self, _count, _phase, _timeout_ms):
        self.clock += 1_000_000
        return next(self.replay_admissions), self.clock

    def close(self):
        self.closed = True


class ClassTransferTests(unittest.TestCase):
    def test_fingerprint_accepts_only_one_separating_class(self):
        flows = class_sets()

        unique, rows = fingerprint(TransferOracle(flows, {2}), flows, 3, seed=7)
        ambiguous, _ = fingerprint(TransferOracle(flows, {1, 2}), flows, 3, seed=7)

        self.assertEqual(2, unique)
        self.assertEqual([[False, False, True, False]] * 3, rows)
        self.assertIsNone(ambiguous)

    def test_transfer_replays_the_fingerprinted_class(self):
        flows = class_sets()
        oracle = TransferOracle(flows, {3}, [True, False, True])
        args = types.SimpleNamespace(screen_blocks=2, seed=7, cycles=3, replay_keys=1)
        record = {"target_port": 50002, "target_class": None}

        with mock.patch("no_key_attack.class_transfer.NetworkOracle", return_value=oracle):
            transfer_port(oracle.settings, flows, args, record)

        self.assertEqual(3, record["target_class"])
        self.assertEqual(1, record["unique_sources"])
        self.assertEqual(2, record["chaff_packets_per_cycle"])
        self.assertEqual(2, record["admitted"])
        self.assertEqual([2], record["missed_cycles"])
        self.assertTrue(oracle.closed)

    def test_replay_size_adds_the_margin_to_the_minimal_set(self):
        self.assertIsNone(replay_size(None, 2, 86))

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "class-minimal.json"
            path.write_text(json.dumps({"status": "complete", "minimal_size": 21}))
            self.assertEqual(23, replay_size(path, 2, 86))
            with self.assertRaisesRegex(ValueError, "exceed"):
                replay_size(path, 2, 22)


if __name__ == "__main__":
    unittest.main()
