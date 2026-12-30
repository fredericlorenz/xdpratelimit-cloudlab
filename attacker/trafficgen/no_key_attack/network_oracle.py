#!/usr/bin/env python3
"""Send spoofed chaff and observe admission of one owned UDP flow."""

import ipaddress
import random
import socket
import struct
import time
from dataclasses import dataclass

MAGIC = b"RSST"
UDP = 17
PACKET_SIZE = 44
PROBE_RECEIVE_BUFFER = 4 << 20
SO_RCVBUFFORCE = getattr(socket, "SO_RCVBUFFORCE", 33)


class OracleError(RuntimeError):
    """A trial could not give a trustworthy admission decision."""


def failure_message(error):
    message = str(error)
    return f"{type(error).__name__}: {message}" if message else type(error).__name__


class IncompleteTrialError(OracleError):
    """A transient timing condition invalidated one admission trial."""


@dataclass(frozen=True)
class ChaffTuple:
    source: str
    source_port: int
    destination_port: int

    def __post_init__(self):
        address = ipaddress.ip_address(self.source)
        if not isinstance(address, ipaddress.IPv4Address):
            raise ValueError("chaff source must be an IPv4 address")
        for name in ("source_port", "destination_port"):
            value = getattr(self, name)
            if type(value) is not int or not 1 <= value <= 65535:
                raise ValueError(f"{name} must be a UDP port in 1..65535")


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    words = struct.unpack("!" + "H" * (len(data) // 2), data)
    total = sum(words)
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def udp_packet(flow, destination, sequence):
    payload = struct.pack("!IIII", 0, sequence & 0xFFFFFFFF, 0, 0)
    source_bytes = socket.inet_aton(flow.source)
    destination_bytes = socket.inet_aton(destination)
    udp_header = struct.pack("!HHHH", flow.source_port, flow.destination_port, 8 + len(payload), 0)
    ip_header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        PACKET_SIZE,
        sequence & 0xFFFF,
        0,
        64,
        UDP,
        0,
        source_bytes,
        destination_bytes,
    )
    ip_header = ip_header[:10] + struct.pack("!H", checksum(ip_header)) + ip_header[12:]
    return ip_header + udp_header + payload


def addresses(network):
    parsed = ipaddress.ip_network(network, strict=True)
    if not isinstance(parsed, ipaddress.IPv4Network) or parsed.num_addresses < 4:
        raise ValueError("source pool must be an IPv4 network with usable hosts")
    return parsed


def candidates(network, count, seed, destination_port):
    pool = addresses(network)
    available = pool.num_addresses - 2
    if type(count) is not int or count < 1:
        raise ValueError("candidate count must be a positive integer")
    if count > available:
        raise ValueError("candidate pool has fewer addresses than requested")
    if type(destination_port) is not int or not 1 <= destination_port <= 65535:
        raise ValueError("destination port must be in 1..65535")

    rng = random.Random(seed)
    offsets = rng.sample(range(1, pool.num_addresses - 1), count)
    return [
        ChaffTuple(str(pool.network_address + offset), rng.randint(1024, 65535), destination_port)
        for offset in offsets
    ]


class NetworkOracle:
    def __init__(self, settings):
        self.settings = settings
        self.flush_pool = addresses(settings.flush_network)
        self.flush_cursor = 1
        self.flush_sources = 0
        self.sent_packets = 0
        self.trials = []
        self.retry_events = []
        self.sequence = 1

        self.raw = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
        try:
            self.raw.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
            self.raw.setsockopt(
                socket.SOL_SOCKET, socket.SO_BINDTODEVICE, settings.interface.encode() + b"\0"
            )

            self.probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                self.probe.setsockopt(
                    socket.SOL_SOCKET, socket.SO_BINDTODEVICE, settings.interface.encode() + b"\0"
                )
                self.probe.setsockopt(socket.SOL_SOCKET, SO_RCVBUFFORCE, PROBE_RECEIVE_BUFFER)
                self.probe.bind((settings.source, settings.source_port))
                self.probe.connect((settings.destination, settings.destination_port))
            except BaseException:
                self.probe.close()
                raise
        except BaseException:
            self.raw.close()
            raise

    def close(self):
        self.probe.close()
        self.raw.close()

    def ensure_budget(self, packets):
        if self.sent_packets + packets > self.settings.max_online_packets:
            raise OracleError("online packet budget exhausted")

    def send_chaff(self, flows):
        self.ensure_budget(len(flows))
        for flow in flows:
            packet = udp_packet(flow, self.settings.destination, self.sequence)
            self.sequence += 1
            sent = self.raw.sendto(packet, (self.settings.destination, 0))
            if sent != len(packet):
                raise OracleError("raw socket sent a partial packet")
            self.sent_packets += 1
            if self.settings.pace_us:
                time.sleep(self.settings.pace_us / 1_000_000)

    def flush(self, packets_per_key=None):
        if packets_per_key is None:
            packets_per_key = self.settings.chaff_packets_per_key

        # Earlier flushes evicted the first sources long ago, so the pool can wrap around
        if self.flush_cursor + self.settings.flush_keys > self.flush_pool.num_addresses - 1:
            self.flush_cursor = 1
        end = self.flush_cursor + self.settings.flush_keys

        rng = random.Random((self.settings.seed << 32) ^ self.flush_cursor)
        flows = [
            ChaffTuple(
                str(self.flush_pool.network_address + offset),
                rng.randint(1024, 65535),
                self.settings.chaff_port,
            )
            for offset in range(self.flush_cursor, end)
        ]
        self.flush_cursor = end
        self.flush_sources += self.settings.flush_keys
        self.send_chaff([flow for flow in flows for _ in range(packets_per_key)])
        if self.settings.settle_ms:
            time.sleep(self.settings.settle_ms / 1000)

    def probe_batch(self, trial_id, phase, count, expected, timeout_ms, grace_ms):
        self.ensure_budget(count)
        payloads = set()
        started = None
        for offset in range(count):
            payload = MAGIC + struct.pack(
                "!III",
                self.sequence & 0xFFFFFFFF,
                trial_id & 0xFFFFFFFF,
                (phase + offset) & 0xFFFFFFFF,
            )
            self.sequence += 1
            payloads.add(payload)
            if started is None:
                started = time.monotonic_ns()
            self.probe.send(payload)
            self.sent_packets += 1
        sent = time.monotonic()

        echoed = 0
        while payloads:
            wait_ms = timeout_ms if echoed >= expected else max(timeout_ms, grace_ms)
            remaining = sent + wait_ms / 1000 - time.monotonic()
            if remaining <= 0:
                break
            self.probe.settimeout(remaining)
            try:
                received = self.probe.recv(2048)
            except socket.timeout:
                break
            if received in payloads:
                payloads.remove(received)
                echoed += 1
        return echoed, started

    def target_probe(self, trial_id, phase, timeout_ms):
        echoed, started = self.probe_batch(trial_id, phase, 1, 0, timeout_ms, timeout_ms)
        return echoed == 1, started

    def target_blocked(self, trial_id, phase, first_admitted=None):
        count = self.settings.burst_packets + (first_admitted is None)

        def exhaust(phase):
            echoed, started = self.probe_batch(
                trial_id,
                phase,
                count,
                count - 1,
                self.settings.timeout_ms,
                self.settings.anchor_timeout_ms,
            )
            return echoed, started, phase + count

        echoed, started, phase = exhaust(phase)
        if first_admitted is None and echoed == 0:
            time.sleep(self.settings.recovery_wait_ms / 1000)
            echoed, started, phase = exhaust(phase)
            if echoed == 0:
                raise OracleError("target anchor did not receive an echo")
        if first_admitted is not None:
            started = first_admitted

        if echoed < count - 1:
            raise IncompleteTrialError("target burst ended before the calibrated count")
        if echoed == count:
            raise OracleError("target allowance recovered before chaff; recalibrate burst or rate")
        return started, phase

    def trial(self, flows, label):
        self.flush()
        trial_id = len(self.trials) + 1
        started, phase = self.target_blocked(trial_id, 1)
        self.send_chaff(
            [flow for flow in flows for _ in range(self.settings.chaff_packets_per_key)]
        )
        if self.settings.settle_ms:
            time.sleep(self.settings.settle_ms / 1000)

        admitted, retry_started = self.target_probe(trial_id, phase, self.settings.timeout_ms)
        elapsed_ms = (retry_started - started) / 1_000_000
        if elapsed_ms >= self.settings.deadline_ms:
            raise IncompleteTrialError(
                "retry missed recovery deadline; shorten trial or lower rate"
            )

        self.trials.append(
            {
                "label": label,
                "keys": len(flows),
                "admitted": admitted,
                "retry_elapsed_ms": round(elapsed_ms, 3),
                "flush_keys": self.settings.flush_keys,
                "burst_packets": self.settings.burst_packets,
                "chaff_packets_per_key": self.settings.chaff_packets_per_key,
            }
        )
        return admitted

    def score(self, flows, label, repeats, required):
        successes = sum(self.trial(flows, label) for _ in range(repeats))
        return successes >= required

    def cycle(self, flows, cycles, label):
        """Test immediate reuse of one set without flushing between cycles."""
        self.flush()
        trial_id = len(self.trials) + 1
        phase = 1
        first_admitted = None
        outcomes = []

        for _ in range(cycles):
            started, phase = self.target_blocked(trial_id, phase, first_admitted)
            self.send_chaff(
                [flow for flow in flows for _ in range(self.settings.chaff_packets_per_key)]
            )
            if self.settings.settle_ms:
                time.sleep(self.settings.settle_ms / 1000)
            admitted, retry_started = self.target_probe(trial_id, phase, self.settings.timeout_ms)
            phase += 1
            elapsed_ms = (retry_started - started) / 1_000_000
            if elapsed_ms >= self.settings.deadline_ms:
                raise IncompleteTrialError("cycle retry missed recovery deadline")
            outcomes.append(admitted)
            if not admitted:
                break
            first_admitted = retry_started

        self.trials.append(
            {
                "label": label,
                "keys": len(flows),
                "cycle_admissions": outcomes,
                "flush_keys": self.settings.flush_keys,
            }
        )
        return outcomes
