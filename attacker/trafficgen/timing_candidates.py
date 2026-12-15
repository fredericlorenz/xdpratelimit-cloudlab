"""Load blind RTT runs as repeated observations per candidate."""

import json
import statistics

RTT_SOURCES = ("user", "kernel")


def candidate(sample):
    """Source address, source port and destination port that identify a candidate."""
    return (
        sample.get("candidate_source"),
        sample.get("candidate_source_port"),
        sample.get("candidate_destination_port"),
    )


def is_rtt(value):
    return type(value) is int and value >= 0


def loaded_rtts(sample, field):
    """The given RTT field of every answered loaded probe or of the single loaded probe."""
    probes = sample.get("loaded_probes")
    if probes:
        return [probe.get(field) for probe in probes if probe.get("received")]
    if sample.get("loaded_received"):
        return [sample.get(f"loaded_{field}")]
    return []


def latency_delta(sample, rtt_source="user"):
    """Median loaded RTT minus baseline RTT. Raises ValueError for incomplete samples."""
    if not sample.get("baseline_received"):
        raise ValueError("a timing sample has no baseline response")

    # Kernel timestamps exclude the time the sender spent finishing its burst
    field = "kernel_rtt_ns" if rtt_source == "kernel" else "rtt_ns"
    values = loaded_rtts(sample, field)
    baseline = sample.get(f"baseline_{field}")

    if not values or not all(is_rtt(value) for value in values):
        raise ValueError("a timing sample has incomplete loaded responses")
    if not is_rtt(baseline):
        raise ValueError("a timing sample has an invalid baseline RTT")

    return statistics.median(values) - baseline


def is_blind_result(document):
    return (
        document.get("schema_version") in (3, 4)
        and document.get("mode") == "rtt"
        and document.get("blind_candidates") is True
        and isinstance(document.get("samples"), list)
        and len(document["samples"]) > 0
    )


def load_run(path, rtt_source="user"):
    """Probe queue and, per candidate, its observations in measurement order."""
    document = json.loads(path.read_text(encoding="utf-8"))
    if rtt_source not in RTT_SOURCES:
        raise ValueError(f"RTT source must be one of {RTT_SOURCES}")

    kernel_stamps = document.get("schema_version") == 4 and document.get("kernel_rx_timestamps")
    if rtt_source == "kernel" and kernel_stamps is not True:
        raise ValueError(f"{path} has no kernel receive timestamps")
    if not is_blind_result(document):
        raise ValueError(f"{path} is not a complete blind RTT result")

    rows = {}
    seen = set()
    for position, sample in enumerate(document["samples"]):
        key = candidate(sample)
        source, source_port, destination_port = key
        pass_index = sample.get("pass", 0)
        valid = isinstance(source, str) and type(source_port) is int
        valid = valid and type(destination_port) is int and type(pass_index) is int
        if not valid or (key, pass_index) in seen:
            raise ValueError(f"{path} has invalid or duplicate candidates")
        seen.add((key, pass_index))

        label = sample.get("class")
        if label not in {"same", "different", "unknown"}:
            raise ValueError(f"{path} has an invalid queue label")
        same_queue = None if label == "unknown" else label == "same"

        trial = sample.get("trial", position)
        if type(trial) is not int:
            raise ValueError(f"{path} has an invalid trial number")

        row = rows.setdefault(key, {"observations": [], "same_queue": same_queue})
        if row["same_queue"] != same_queue:
            raise ValueError("evaluator queue labels changed between passes")
        row["observations"].append((trial, latency_delta(sample, rtt_source)))

    if len({len(row["observations"]) for row in rows.values()}) != 1:
        raise ValueError(f"{path} measured candidates an unequal number of times")
    for row in rows.values():
        row["observations"].sort()

    return document["probe_queue"], rows


def load_pool(paths, rtt_source="user"):
    """Loads repeated runs of one candidate pool and checks that they match."""
    runs = [load_run(path, rtt_source) for path in paths]
    if not runs:
        raise ValueError("no runs given")

    queue, first = runs[0]
    if any(run_queue != queue for run_queue, _ in runs):
        raise ValueError("repeated runs use different probe queues")
    if any(set(rows) != set(first) for _, rows in runs):
        raise ValueError("repeated runs do not contain the same candidate pool")
    for key in first:
        if len({rows[key]["same_queue"] for _, rows in runs}) != 1:
            raise ValueError("evaluator queue labels changed between repeated runs")

    return runs
