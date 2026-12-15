#!/usr/bin/env python3
"""Capture frozen BPF evidence using the victim verifier implementation."""

import argparse
import sys
import time
from pathlib import Path


def capture_when_idle(capture, program_id, attempts=5):
    """Retry the verifier's consistency snapshot after residual packets stop."""
    for attempt in range(attempts):
        try:
            return capture(program_id)
        except ValueError as error:
            if "changed during capture" not in str(error) or attempt + 1 == attempts:
                raise
            time.sleep(0.05)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repository", type=Path)
    parser.add_argument("program_id", type=int)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()

    sys.path.insert(0, str(args.repository / "victim/ratelimit"))
    from verify_attack import capture, save_json

    save_json(args.output, capture_when_idle(capture, args.program_id))


if __name__ == "__main__":
    main()
