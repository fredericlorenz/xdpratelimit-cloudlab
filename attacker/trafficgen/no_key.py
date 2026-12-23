#!/usr/bin/env python3
"""Entry point for attack workflows that do not use the victim's RSS key."""

import importlib
import sys


STAGES = {
    "profile": (
        "no_key_attack.calibrate",
        "calibrate the owned-flow oracle and discover a candidate set",
    ),
    "direct": (
        "no_key_attack.direct",
        "learn or replay a direct eviction set",
    ),
    "rank": (
        "no_key_attack.rank",
        "learn and refine a ranked eviction set",
    ),
    "replay-rank": (
        "no_key_attack.rank_replay",
        "replay a ranked set without flushes from controlled starting states",
    ),
    "rank-generalization": (
        "no_key_attack.rank_generalization",
        "derive fresh schedules from a ranked set",
    ),
    "validate-rank-generalization": (
        "no_key_attack.rank_generalization_experiment",
        "compare fresh predicted schedules with random controls",
    ),
    "learn-class-model": (
        "no_key_attack.learn_class_model",
        "infer and validate reusable RSS equivalence classes",
    ),
    "minimize-class-model": (
        "no_key_attack.class_minimal",
        "find and replay the shortest fresh-source set of the active class",
    ),
    "transfer-class-model": (
        "no_key_attack.class_transfer",
        "fingerprint other target flows and replay their class schedule",
    ),
    "replay-schedule": (
        "no_key_attack.replay_schedule",
        "replay a validated packet schedule",
    ),
    "blind-sweep": (
        "no_key_attack.blind_sweep",
        "measure reset probability for random identity sets",
    ),
}


def main(argv=None):
    arguments = sys.argv[1:] if argv is None else list(argv)
    if not arguments or arguments[0] in ("-h", "--help"):
        print("usage: no_key.py STAGE [stage options]\n")
        for name, (_, description) in STAGES.items():
            print(f"  {name:10} {description}")
        return 0 if arguments else 2

    stage, *stage_arguments = arguments
    if stage not in STAGES:
        print(f"unknown no-key stage: {stage}; use --help", file=sys.stderr)
        return 2
    module = importlib.import_module(STAGES[stage][0])
    result = module.main(stage_arguments)
    return 0 if result is None else result


if __name__ == "__main__":
    raise SystemExit(main())
