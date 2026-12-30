"""Offline tests for raw packet construction and target-state handling."""

import ipaddress
import socket
import struct
import types
import unittest

from no_key_attack.network_oracle import (
    ChaffTuple,
    IncompleteTrialError,
    NetworkOracle,
    OracleError,
    candidates,
    checksum,
    failure_message,
    udp_packet,
)


class PacketTests(unittest.TestCase):
    def test_packet_has_valid_ipv4_header_and_distinct_source(self):
        packet = udp_packet(ChaffTuple("10.100.1.2", 14000, 1235), "10.77.0.1", 7)
        self.assertEqual(len(packet), 44)
        self.assertEqual(checksum(packet[:20]), 0)
        self.assertEqual(packet[12:16], ipaddress.IPv4Address("10.100.1.2").packed)
        self.assertEqual(struct.unpack("!HH", packet[20:24]), (14000, 1235))

    def test_candidate_generation_is_distinct_and_reproducible(self):
        first = candidates("10.100.0.0/24", 32, 7, 1235)
        second = candidates("10.100.0.0/24", 32, 7, 1235)
        self.assertEqual(first, second)
        self.assertEqual(32, len({flow.source for flow in first}))

    def test_chaff_tuple_rejects_invalid_addresses_and_ports(self):
        for arguments in (
            ("::1", 1000, 1235),
            ("10.100.0.1", 0, 1235),
            ("10.100.0.1", 1000, 65536),
        ):
            with self.subTest(arguments=arguments), self.assertRaises(ValueError):
                ChaffTuple(*arguments)


class FailureMessageTests(unittest.TestCase):
    def test_message_names_the_exception_even_without_text(self):
        self.assertEqual(failure_message(KeyError("rx")), "KeyError: 'rx'")
        self.assertEqual(failure_message(AssertionError()), "AssertionError")


class TargetStateTests(unittest.TestCase):
    def test_packet_budget_is_a_hard_ceiling(self):
        oracle = object.__new__(NetworkOracle)
        oracle.settings = types.SimpleNamespace(max_online_packets=10)
        oracle.sent_packets = 9
        oracle.ensure_budget(1)
        with self.assertRaisesRegex(OracleError, "budget exhausted"):
            oracle.ensure_budget(2)

    def test_target_blocked_sends_one_probe_more_than_the_remaining_burst(self):
        class Fake:
            settings = types.SimpleNamespace(
                anchor_timeout_ms=20, timeout_ms=5, recovery_wait_ms=0, burst_packets=3
            )

            def __init__(self, *echoes):
                self.echoes = list(echoes)
                self.batches = []

            def probe_batch(self, trial_id, phase, count, expected, timeout_ms, grace_ms):
                self.batches.append((phase, count, expected))
                return self.echoes.pop(0), phase * 1_000_000

        fresh = Fake(3)
        self.assertEqual((1_000_000, 5), NetworkOracle.target_blocked(fresh, 1, 1))
        self.assertEqual([(1, 4, 3)], fresh.batches)

        chained = Fake(2)
        started, phase = NetworkOracle.target_blocked(chained, 1, 10, first_admitted=9_000_000)
        self.assertEqual((9_000_000, 13, [(10, 3, 2)]), (started, phase, chained.batches))

        retried = Fake(0, 3)
        self.assertEqual((5_000_000, 9), NetworkOracle.target_blocked(retried, 1, 1))

        with self.assertRaises(IncompleteTrialError):
            NetworkOracle.target_blocked(Fake(2), 1, 1)
        with self.assertRaisesRegex(OracleError, "recovered before chaff"):
            NetworkOracle.target_blocked(Fake(4), 1, 1)
        with self.assertRaisesRegex(OracleError, "anchor did not receive"):
            NetworkOracle.target_blocked(Fake(0, 0), 1, 1)

    def test_probe_batch_counts_only_its_own_echoes(self):
        class Socket:
            def __init__(self):
                self.replies = [b"stale"]

            def send(self, payload):
                self.replies.append(payload)

            def settimeout(self, _seconds):
                pass

            def recv(self, _size):
                if len(self.replies) > 1:
                    return self.replies.pop(0)
                raise socket.timeout

        oracle = object.__new__(NetworkOracle)
        oracle.settings = types.SimpleNamespace(max_online_packets=10)
        oracle.sent_packets = 0
        oracle.sequence = 1
        oracle.probe = Socket()

        echoed, started = oracle.probe_batch(1, 1, 4, 3, 5, 20)

        self.assertEqual((3, 4, 5), (echoed, oracle.sent_packets, oracle.sequence))
        self.assertIsInstance(started, int)

    def test_flush_wraps_around_the_source_pool(self):
        oracle = object.__new__(NetworkOracle)
        oracle.settings = types.SimpleNamespace(
            flush_keys=3, chaff_packets_per_key=1, seed=1, chaff_port=1235, settle_ms=0
        )
        oracle.flush_pool = ipaddress.ip_network("10.192.0.0/29")
        oracle.flush_cursor = 1
        oracle.flush_sources = 0
        sent = []
        oracle.send_chaff = sent.append

        for _ in range(3):
            oracle.flush()

        sources = [[flow.source.split(".")[-1] for flow in flows] for flows in sent]
        self.assertEqual(sources, [["1", "2", "3"], ["4", "5", "6"], ["1", "2", "3"]])
        self.assertEqual(oracle.flush_sources, 9)


if __name__ == "__main__":
    unittest.main()
