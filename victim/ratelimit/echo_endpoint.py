#!/usr/bin/env python3
"""Minimal UDP echo endpoint for admission and timing probes."""

import argparse
from contextlib import nullcontext
import ipaddress
import secrets
import signal
import socket
from pathlib import Path

from sender_validation import DEFAULT_COOKIE_LIFETIME_SECONDS, AdmissionMap, handle_packet

PROBE_MAGIC = b"RSST"
SO_RCVBUFFORCE = getattr(socket, "SO_RCVBUFFORCE", 33)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bind", required=True, help="experiment IPv4 address")
    parser.add_argument("--port", required=True, type=int)
    parser.add_argument("--interface", help="bind the socket to this interface")
    parser.add_argument("--ready-file", type=Path)
    parser.add_argument(
        "--admission-pin", type=Path, help="pinned XDP admission map; enables sender challenges"
    )
    parser.add_argument(
        "--validation-lifetime-seconds", type=int, default=DEFAULT_COOKIE_LIFETIME_SECONDS
    )
    parser.add_argument(
        "--receive-buffer", type=int, help="socket receive buffer in bytes for long probe bursts"
    )
    args = parser.parse_args(argv)

    if not 1 <= args.port <= 65535:
        parser.error("port must be in 1..65535")
    if not 1 <= args.validation_lifetime_seconds <= 3600:
        parser.error("validation lifetime must be in 1..3600 seconds")
    if args.receive_buffer is not None and args.receive_buffer < 1:
        parser.error("receive buffer must be positive")
    try:
        ipaddress.IPv4Address(args.bind)
    except ipaddress.AddressValueError as error:
        parser.error(f"bind must be an IPv4 address: {error}")

    lifetime_ns = args.validation_lifetime_seconds * 1_000_000_000
    running = True
    secret = secrets.token_bytes(32) if args.admission_pin else None

    def stop(_signum, _frame):
        nonlocal running
        running = False

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)

    context = AdmissionMap(args.admission_pin) if args.admission_pin else nullcontext(None)
    with context as admission_map:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
            if args.interface:
                server.setsockopt(
                    socket.SOL_SOCKET, socket.SO_BINDTODEVICE, args.interface.encode() + b"\0"
                )

            if args.receive_buffer:
                server.setsockopt(socket.SOL_SOCKET, SO_RCVBUFFORCE, args.receive_buffer)

            server.bind((args.bind, args.port))
            server.settimeout(0.5)
            if args.ready_file:
                args.ready_file.write_text(f"{args.bind}:{args.port}\n", encoding="utf-8")

            try:
                while running:
                    try:
                        payload, peer = server.recvfrom(2048)
                    except socket.timeout:
                        continue

                    if admission_map is not None:
                        response = handle_packet(
                            payload,
                            peer,
                            args.bind,
                            args.port,
                            secret,
                            admission_map,
                            lifetime_ns=lifetime_ns,
                        )
                        if response is not None:
                            try:
                                server.sendto(response, peer)
                            except OSError:
                                pass  # A spoofed source may have no return route.
                            continue

                    if len(payload) == 16 and payload.startswith(PROBE_MAGIC):
                        try:
                            server.sendto(payload, peer)
                        except OSError:
                            pass
            finally:
                if args.ready_file:
                    args.ready_file.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
