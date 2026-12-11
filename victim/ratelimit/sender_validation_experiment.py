#!/usr/bin/env python3
"""Generate bounded sender-validation traffic and record a complete transcript."""

import argparse
import json
import secrets
import socket
import time

from sender_validation import ACK, CHALLENGE, PACKET_LENGTH, REQUEST, RESPONSE

PROBE_MAGIC = b"RSST"


class Client:
    def __init__(self, source, destination, port, interface, timeout_ms):
        self.peer = (destination, port)
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        if interface:
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE,
                                   interface.encode() + b"\0")
        self.socket.bind((source, 0))
        self.socket.settimeout(timeout_ms / 1000)

    def close(self):
        self.socket.close()

    def exchange(self, payload, expected):
        started = time.monotonic_ns()
        self.socket.sendto(payload, self.peer)
        try:
            reply, sender = self.socket.recvfrom(2048)
        except socket.timeout:
            return None, time.monotonic_ns() - started

        elapsed = time.monotonic_ns() - started
        if sender != self.peer or not reply.startswith(expected):
            return None, elapsed
        return reply, elapsed

    def challenge(self):
        nonce = secrets.token_bytes(12)
        request = REQUEST + nonce + secrets.token_bytes(24)
        reply, elapsed = self.exchange(request, CHALLENGE)
        if reply is None or len(reply) != PACKET_LENGTH or reply[12:24] != nonce:
            raise RuntimeError("challenge exchange failed")
        return RESPONSE + reply[4:], elapsed

    def response(self, cookie):
        reply, elapsed = self.exchange(cookie, ACK)
        accepted = reply is not None and reply == ACK + cookie[12:24]
        return accepted, elapsed

    def probe(self):
        payload = PROBE_MAGIC + secrets.token_bytes(12)
        reply, elapsed = self.exchange(payload, PROBE_MAGIC)
        return reply == payload, elapsed


def fresh_admission(source, args):
    client = Client(source, args.destination, args.port, args.interface,
                    args.timeout_ms)
    try:
        cookie, challenge_ns = client.challenge()
        accepted, response_ns = client.response(cookie)
        admitted, probe_ns = client.probe()
    finally:
        client.close()

    return {
        "source": source,
        "challenge_received": True,
        "ack_received": accepted,
        "application_reply_received": admitted,
        "challenge_rtt_ns": challenge_ns,
        "response_rtt_ns": response_ns,
        "application_rtt_ns": probe_ns,
    }


def run_admission(args):
    records = []
    for index, source in enumerate(args.sources):
        records.append(fresh_admission(source, args))
        if index + 1 < len(args.sources):
            time.sleep(args.pace_ms / 1000)

    return {"reply_capable_admissions": records, "cookie_replays": []}


def replay_attempt(client, cookie, label, expected):
    accepted, elapsed = client.response(cookie)
    return {
        "case": label,
        "source": client.socket.getsockname()[0],
        "ack_received": accepted,
        "expected_ack": expected,
        "rtt_ns": elapsed,
    }


def run_replay(args):
    original = Client(args.sources[0], args.destination, args.port, args.interface,
                      args.timeout_ms)
    other = Client(args.sources[1], args.destination, args.port, args.interface,
                   args.timeout_ms)
    try:
        cookie, challenge_ns = original.challenge()
        accepted, response_ns = original.response(cookie)
        admitted, probe_ns = original.probe()
        original_record = {
            "source": args.sources[0],
            "challenge_received": True,
            "ack_received": accepted,
            "application_reply_received": admitted,
            "challenge_rtt_ns": challenge_ns,
            "response_rtt_ns": response_ns,
            "application_rtt_ns": probe_ns,
        }

        replays = [replay_attempt(original, cookie, "same-address-before-expiry", True)]
        replays.append(replay_attempt(other, cookie, "different-address", False))

        other.close()
        other = None
        other_record = fresh_admission(args.sources[1], args)

        time.sleep(args.lifetime_seconds + args.expiry_grace_ms / 1000)
        replays.append(replay_attempt(original, cookie, "same-address-after-expiry", False))
    finally:
        original.close()
        if other is not None:
            other.close()

    return {
        "reply_capable_admissions": [original_record, other_record],
        "cookie_replays": replays,
    }


def run_budget(args):
    client = Client(args.sources[0], args.destination, args.port, args.interface,
                    args.timeout_ms)
    started = time.monotonic_ns()
    try:
        for _ in range(args.packets):
            request = REQUEST + secrets.token_bytes(PACKET_LENGTH - len(REQUEST))
            client.socket.sendto(request, client.peer)
            if args.pace_us:
                time.sleep(args.pace_us / 1_000_000)
    finally:
        client.close()
    finished = time.monotonic_ns()

    return {
        "packets_sent": args.packets,
        "send_duration_ns": finished - started,
        "reply_capable_admissions": [],
        "cookie_replays": [],
    }


def run_handshake(args):
    samples = []
    admission = None
    for index in range(args.samples):
        client = Client(args.sources[0], args.destination, args.port, args.interface,
                        args.timeout_ms)
        try:
            handshake_started = time.monotonic_ns()
            cookie, challenge_ns = client.challenge()
            accepted, response_ns = client.response(cookie)
            handshake_ns = time.monotonic_ns() - handshake_started
            application_reply, application_ns = client.probe()
            samples.append({
                "application_reply_received": application_reply,
                "application_rtt_ns": application_ns,
                "challenge_rtt_ns": challenge_ns,
                "response_rtt_ns": response_ns,
                "total_ns": handshake_ns,
                "ack_received": accepted,
            })
            if admission is None:
                admission = {
                    "source": args.sources[0],
                    "challenge_received": True,
                    "ack_received": accepted,
                    "application_reply_received": application_reply,
                    "challenge_rtt_ns": challenge_ns,
                    "response_rtt_ns": response_ns,
                    "application_rtt_ns": application_ns,
                }
        finally:
            client.close()
        if index + 1 < args.samples:
            time.sleep(args.pace_ms / 1000)

    return {
        "source": args.sources[0],
        "samples": samples,
        "reply_capable_admissions": [admission],
        "cookie_replays": [],
    }


def parse_arguments(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", required=True,
                        choices=("admission", "replay", "budget", "handshake"))
    parser.add_argument("--source", dest="sources", action="append", required=True)
    parser.add_argument("--destination", required=True)
    parser.add_argument("--port", required=True, type=int)
    parser.add_argument("--interface")
    parser.add_argument("--timeout-ms", type=int, default=250)
    parser.add_argument("--pace-ms", type=int, default=100)
    parser.add_argument("--pace-us", type=int, default=0)
    parser.add_argument("--packets", type=int, default=0)
    parser.add_argument("--samples", type=int, default=0)
    parser.add_argument("--lifetime-seconds", type=int, default=2)
    parser.add_argument("--expiry-grace-ms", type=int, default=250)
    parser.add_argument("--trial-id", required=True, type=int)
    args = parser.parse_args(argv)

    if not 1 <= args.port <= 65535 or args.timeout_ms < 1:
        parser.error("port and timeout must be positive and valid")
    if args.mode == "replay" and len(args.sources) != 2:
        parser.error("replay mode requires exactly two reply-capable sources")
    if args.mode == "budget" and (len(args.sources) != 1 or args.packets < 1):
        parser.error("budget mode requires one source and a positive packet count")
    if args.mode == "handshake" and (len(args.sources) != 1 or args.samples < 1):
        parser.error("handshake mode requires one source and positive samples")
    if args.mode == "admission" and len(set(args.sources)) != len(args.sources):
        parser.error("admission sources must be distinct")
    return args


def main(argv=None):
    args = parse_arguments(argv)
    runners = {
        "admission": run_admission,
        "replay": run_replay,
        "budget": run_budget,
        "handshake": run_handshake,
    }
    result = {
        "schema_version": 1,
        "trial_id": args.trial_id,
        "mode": args.mode,
        "sources": args.sources,
        **runners[args.mode](args),
    }
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
