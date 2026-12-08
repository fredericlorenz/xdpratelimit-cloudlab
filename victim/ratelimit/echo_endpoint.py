#!/usr/bin/env python3
"""Minimal UDP echo endpoint for admission and timing probes."""

import argparse
import signal
import socket
from pathlib import Path

PROBE_MAGIC = b"RSST"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bind", required=True, help="experiment IPv4 address")
    parser.add_argument("--port", required=True, type=int)
    parser.add_argument("--interface", help="bind the socket to this interface")
    parser.add_argument("--ready-file", type=Path)
    args = parser.parse_args(argv)

    if not 1 <= args.port <= 65535:
        parser.error("port must be in 1..65535")

    running = True

    def stop(_signum, _frame):
        nonlocal running
        running = False

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
        if args.interface:
            server.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE,
                              args.interface.encode() + b"\0")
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
                if len(payload) == 16 and payload.startswith(PROBE_MAGIC):
                    server.sendto(payload, peer)
        finally:
            if args.ready_file:
                args.ready_file.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
