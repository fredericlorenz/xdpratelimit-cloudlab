"""Offline tests for raw packet construction and target-state handling."""

import ipaddress
import struct
import types
import unittest

from no_key_attack.network_oracle import (
    ChaffTuple,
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

    def test_target_blocked_consumes_burst_and_reuses_first_admission(self):
        class Fake:
            settings = types.SimpleNamespace(
                anchor_timeout_ms=20,
                timeout_ms=5,
                recovery_wait_ms=1050,
                burst_packets=3,
            )

            def __init__(self):
                self.phases = []

            def target_probe(self, trial_id, phase, timeout_ms):
                self.phases.append(phase)
                return len(self.phases) != 4, phase * 1_000_000

        fake = Fake()
        started, phase = NetworkOracle.target_blocked(fake, 1, 1)
        self.assertEqual((started, phase, fake.phases), (1_000_000, 5, [1, 2, 3, 4]))

        class Reused(Fake):
            def target_probe(self, trial_id, phase, timeout_ms):
                self.phases.append(phase)
                return len(self.phases) != 3, phase * 1_000_000

        reused = Reused()
        started, phase = NetworkOracle.target_blocked(reused, 1, 10, first_admitted=9_000_000)
        self.assertEqual((started, phase, reused.phases), (9_000_000, 13, [10, 11, 12]))


if __name__ == "__main__":
    unittest.main()
