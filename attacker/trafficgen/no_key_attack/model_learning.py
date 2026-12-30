"""Calibrate group tests, fit class models and validate fresh tuples."""

import json
import math
import os
import random
import time
from collections import Counter
from dataclasses import asdict

from no_key_attack.candidate_ranking import rank_prefix
from no_key_attack.network_oracle import (
    ChaffTuple,
    IncompleteTrialError,
)
from no_key_attack.rss_class_model import (
    fit_consensus,
    make_schedules,
    syndrome,
    tuple_vector,
)

# Batches are fractions of the working set and fits are fractions of the confirmed batch.
# Both reproduce the sizes tuned on 1024-source pools.
BATCH_FRACTIONS = (5 / 16, 11 / 32, 3 / 8)
FIT_FRACTIONS = (2 / 5, 9 / 20, 1 / 2)
MIN_FIT_KEYS = 35


def batch_sizes(pool_size):
    sizes = sorted({round(fraction * pool_size) for fraction in BATCH_FRACTIONS})
    if sizes[0] < MIN_FIT_KEYS:
        raise ValueError(f"working set must leave at least {MIN_FIT_KEYS} sources per batch")
    return sizes


def fit_sizes(batch_size, bits=None):
    # Finer classes leave fewer target flows in the batch, so 3 bits fit 5/8 as many keys
    scale = 1 if bits is None else min(1, 5 / (1 << bits))
    return sorted(
        {max(MIN_FIT_KEYS, round(fraction * scale * batch_size)) for fraction in FIT_FRACTIONS}
    )


def largest_class(flows, masks, network):
    """Count the flows of the most populated class, which evict the target like the batch."""
    counts = Counter(syndrome(tuple_vector(asdict(flow), network), masks) for flow in flows)
    return max(counts.values())


def parse_counts(text):
    try:
        values = sorted({int(part) for part in text.split(",")})
    except (AttributeError, ValueError) as error:
        raise ValueError("counts must be comma-separated integers") from error
    if not values or values[0] < 1:
        raise ValueError("counts must be positive integers")
    return values


def save_checkpoint(path, document):
    """Atomically replace a checkpoint within one experiment directory."""
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    os.replace(temporary, path)


def observed_call(oracle, method, flows, label):
    """Retry a transiently incomplete trial after the target fully refills."""
    for attempt in range(3):
        try:
            return method(flows, label)
        except IncompleteTrialError as error:
            oracle.retry_events.append(
                {
                    "label": label,
                    "attempt": attempt + 1,
                    "error": str(error),
                    "packets_sent": oracle.sent_packets,
                }
            )
            if attempt == 2:
                raise
            time.sleep(oracle.settings.recovery_wait_ms / 1000)


def test_random_group(oracle, pool, size, rng, label):
    indices = rng.sample(range(len(pool)), size)
    rng.shuffle(indices)
    admitted = bool(observed_call(oracle, oracle.trial, [pool[index] for index in indices], label))
    return {"indices": indices, "admitted": admitted}


def calibrate_group_size(oracle, pool, rng, label, rows, pilot_count=25):
    """Bracket the admission transition and retain a balanced pilot."""
    if len(pool) < 2 or type(pilot_count) is not int or pilot_count < 1:
        raise ValueError("group calibration requires a pool and positive pilot count")

    low, high = 0, len(pool)
    center = None
    for _ in range(10):
        if high - low <= 3:
            break
        size = (low + high) // 2
        outcomes = [
            test_random_group(oracle, pool, size, rng, f"{label}-bracket-{size}") for _ in range(6)
        ]
        passed = sum(row["admitted"] for row in outcomes)

        rows.append(
            {
                "phase": "bracket",
                "size": size,
                "admissions": passed,
                "trials": len(outcomes),
            }
        )

        if 2 <= passed <= 4:
            center = size
            break
        if passed <= 1:
            low = size
        else:
            high = size

    if center is None:
        center = max(1, min(len(pool) - 1, (low + high) // 2))
    span = max(2, round(center * 0.025))
    sizes = sorted({max(1, min(len(pool) - 1, center + delta)) for delta in (-span, 0, span)})
    local = []
    for size in sizes:
        outcomes = [
            test_random_group(oracle, pool, size, rng, f"{label}-local-{size}") for _ in range(10)
        ]
        passed = sum(row["admitted"] for row in outcomes)
        local.append((size, passed))
        rows.append(
            {
                "phase": "local",
                "size": size,
                "admissions": passed,
                "trials": len(outcomes),
            }
        )

    size = min(local, key=lambda item: (abs(item[1] / 10 - 0.5), -item[0]))[0]
    step = max(2, round(len(pool) * 0.018))
    for attempt in range(4):
        pilot = [
            test_random_group(oracle, pool, size, rng, f"{label}-pilot-{attempt}")
            for _ in range(pilot_count)
        ]
        passed = sum(row["admitted"] for row in pilot)
        accepted = pilot_count * 0.25 <= passed <= pilot_count * 0.75
        rows.append(
            {
                "phase": "pilot",
                "size": size,
                "admissions": passed,
                "trials": pilot_count,
                "accepted": accepted,
            }
        )
        if accepted:
            return size, pilot
        size = max(
            1,
            min(
                len(pool) - 1,
                size + (step if passed < pilot_count / 2 else -step),
            ),
        )
    raise ValueError(f"{label} calibration did not yield balanced outcomes")


def extend_training(oracle, pool, rng, rows, limit, size, label):
    if limit < len(rows):
        raise ValueError("training limit is smaller than existing observations")
    while len(rows) < limit:
        rows.append(test_random_group(oracle, pool, size, rng, label))
    return sum(row["admitted"] for row in rows)


def confirmed_batch(oracle, pool, ranking, sizes, label):
    checks = []
    for size in sizes:
        if not 1 <= size <= len(ranking):
            raise ValueError("confirmation size exceeds the ranking")
        indices = sorted(index for index, _ in ranking[:size])
        flows = [pool[index] for index in indices]

        isolated = [
            bool(observed_call(oracle, oracle.trial, flows, f"{label}-{size}-isolated"))
            for _ in range(3)
        ]
        cycles = (
            observed_call(
                oracle,
                lambda tested, tagged: oracle.cycle(tested, 10, tagged),
                flows,
                f"{label}-{size}-continuous",
            )
            if all(isolated)
            else []
        )

        checks.append(
            {
                "size": size,
                "indices": indices,
                "isolated_admissions": isolated,
                "continuous_admissions": cycles,
            }
        )
        if len(cycles) == 10 and all(cycles):
            return flows, checks
    return None, checks


def fit_candidates(
    batch, training, network, sizes, attempts, minimum, seed, first_count, second_count, bits=None
):
    if any(not 35 <= count <= len(batch) for count in sizes):
        raise ValueError("fit sizes must contain 35..len(batch) candidates")
    if attempts < 1 or not 0 < minimum <= 1:
        raise ValueError("invalid fit attempts or support threshold")

    ranking = rank_prefix(training, len(batch), len(training))
    fitted = []
    for count in sizes:
        selected = [batch[index] for index, _ in ranking[:count]]
        vectors = [tuple_vector(asdict(flow), network) for flow in selected]
        fit_seed = seed ^ (first_count << 16) ^ (second_count << 8) ^ count

        try:
            fit = fit_consensus(
                vectors,
                attempts=attempts,
                base_count=12,
                sample_size=34,
                seed=fit_seed,
                bits=bits,
            )
        except ValueError as error:
            fitted.append({"selected_keys": count, "error": str(error)})
            continue

        support = len(fit["support"])
        fitted.append(
            {
                "selected_keys": count,
                "class_bits": len(fit["masks"]),
                "support": support,
                "support_fraction": round(support / count, 4),
                "masks": list(fit["masks"]),
                "fit_attempt": fit["attempt"],
                "score": round(fit["score"], 2),
                "eligible": support >= math.ceil(minimum * count),
            }
        )

    # Finer models go first because a model finer than the classes fails the screen
    eligible = [row for row in fitted if row.get("eligible")]
    eligible.sort(
        key=lambda row: (
            -row["class_bits"],
            -row["score"],
            -row["support_fraction"],
            -row["selected_keys"],
        )
    )
    return fitted, eligible


def mask_signature(masks):
    """Return a basis-independent identifier for the span of the parity masks."""
    span = {0}
    for mask in masks:
        span |= {value ^ mask for value in span}
    return tuple(sorted(span - {0}))


def validate_model(
    oracle, masks, network, excluded, count, seed, destination_port, label, blocks, replay_cycles
):
    if count < 1 or blocks < 3 or replay_cycles < 1:
        raise ValueError("invalid model-validation dimensions")

    sources, schedules = make_schedules(network, masks, excluded, count, 1, seed, destination_port)
    excluded.update(sources)

    flows = {
        index: [ChaffTuple(**row) for row in sequence] for index, sequence in schedules.items()
    }

    result = {
        "holdout_sources": sources,
        "screen": [],
        "confirmed_blocks": 0,
        "replay_admissions": [],
        "active_class": None,
        "status": "screening",
    }
    classes = range(len(flows))
    rng = random.Random(f"model-validation:{seed}")
    for block in range(blocks):
        order = list(classes)
        rng.shuffle(order)
        outcomes = {}
        for index in order:
            outcomes[index] = bool(
                observed_call(oracle, oracle.trial, flows[index], f"{label}-class-{index}")
            )

        result["screen"].append([outcomes[index] for index in classes])
        if block == 2:
            passing = [index for index in classes if all(row[index] for row in result["screen"])]
            if len(passing) != 1 or any(
                row[index] for row in result["screen"] for index in classes if index != passing[0]
            ):
                result["status"] = "screen_failed"
                return result, None
            result["active_class"] = passing[0]
        if block >= 3:
            active = result["active_class"]
            if outcomes[active] is not True or any(
                outcomes[index] for index in classes if index != active
            ):
                result["status"] = "confirmation_failed"
                return result, None
        result["confirmed_blocks"] += 1

    active = result["active_class"]

    def replay(tested, tagged):
        return oracle.cycle(tested, replay_cycles, tagged)

    result["replay_admissions"] = observed_call(oracle, replay, flows[active], f"{label}-replay")
    if len(result["replay_admissions"]) != replay_cycles or not all(result["replay_admissions"]):
        result["status"] = "replay_failed"
        return result, None

    result["status"] = "validated"
    repeats = oracle.settings.chaff_packets_per_key
    sequence = [asdict(flow) for flow in flows[active] for _ in range(repeats)]
    return result, sequence
