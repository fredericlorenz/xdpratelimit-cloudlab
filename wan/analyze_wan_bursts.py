#!/usr/bin/env python3
"""Summarize a wan_burst_client trace and optionally the server arrival log.

The oracle reads loaded-minus-baseline RTT differences. This script reports how much the WAN path
alone moves that difference for both baseline layouts: the waited baseline, one RTT before the
loaded probe as the current oracle does, and the pipelined baseline, sent right before the burst.
For the waited baseline the server turnaround is subtracted, so the echo server's own scheduling
does not count. The pipelined baseline stays uncorrected, because there the correction only adds
noise.
"""

import argparse
import csv
import json
import math
import statistics
import struct
import sys
from pathlib import Path

PROBE_KINDS = ("waited", "baseline", "loaded")
PROBE_FIELDS = ("sent_ns", "kernel_rx_ns", "user_rx_ns", "server_rx_ns", "server_tx_ns")
PROBE_COLUMNS = [f"{kind}_{field}" for kind in PROBE_KINDS for field in PROBE_FIELDS]
CHAFF_COLUMNS = ["chaff_sent", "chaff_first_sent_ns", "chaff_last_sent_ns"]
CSV_COLUMNS = ["trial", "start_offset_ns"] + PROBE_COLUMNS + CHAFF_COLUMNS

# Probe kind of each baseline. The client records the pipelined baseline as "baseline".
BASELINES = {"waited": "waited", "pipelined": "baseline"}

# The waited baseline is answered in a separate server wake-up, so its turnaround difference is real
# echo server delay. The pipelined baseline arrives right before the loaded probe and subtracting
# the turnaround only adds the server's timestamp noise.
SERVER_CORRECTION = {"waited": True, "pipelined": False}

# Traces recorded before the client was renamed carry the old kind
TRACE_KINDS = ("wan-burst-trace", "wan-train-trace")

KIND_CODES = {"waited": 0, "baseline": 1, "loaded": 2, "chaff": 3}
LOG_FIELDS = ("run_id", "trial", "kind", "index", "source_port", "flags", "rx_ns")


def trace_prefix(path):
    """Accept PREFIX, PREFIX.csv or PREFIX.json."""
    text = str(path)
    for suffix in (".csv", ".json"):
        if text.endswith(suffix):
            return text[: -len(suffix)]
    return text


def parse_row(row):
    return {key: int(value) if value else None for key, value in row.items()}


def load_client(path):
    """Client metadata and one dict per trial with empty fields as None."""
    prefix = trace_prefix(path)
    metadata = json.loads(Path(prefix + ".json").read_text(encoding="utf-8"))
    if metadata.get("kind") not in TRACE_KINDS:
        raise ValueError(f"{prefix}.json is not a wan_burst_client trace")

    with open(prefix + ".csv", newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        if tuple(reader.fieldnames or ()) != tuple(CSV_COLUMNS):
            raise ValueError(f"{prefix}.csv has unexpected columns")
        rows = [parse_row(row) for row in reader]

    return metadata, rows


def probe_rtt(row, kind, source="kernel", server_correction=True):
    """RTT in ns of one probe or None if it was not sent or not answered."""
    sent = row[f"{kind}_sent_ns"]
    received = row[f"{kind}_{source}_rx_ns"]
    if sent is None or received is None:
        return None

    rtt = received - sent
    if not server_correction:
        return rtt

    turnaround = server_turnaround(row, kind)
    return None if turnaround is None else rtt - turnaround


def server_turnaround(row, kind):
    server_rx = row[f"{kind}_server_rx_ns"]
    server_tx = row[f"{kind}_server_tx_ns"]
    if server_rx is None or server_tx is None:
        return None
    return server_tx - server_rx


def oracle_deltas(rows, baseline, source="kernel", server_correction=True):
    """Loaded minus baseline RTT per trial in ns, None where a probe is missing."""
    if baseline not in BASELINES:
        raise ValueError(f"baseline must be one of {tuple(BASELINES)}")

    kind = BASELINES[baseline]
    deltas = []
    for row in rows:
        loaded = probe_rtt(row, "loaded", source, server_correction)
        reference = probe_rtt(row, kind, source, server_correction)
        deltas.append(None if loaded is None or reference is None else loaded - reference)
    return deltas


def percentile(ordered, quantile):
    position = (len(ordered) - 1) * quantile
    lower = math.floor(position)
    upper = min(lower + 1, len(ordered) - 1)
    return ordered[lower] + (position - lower) * (ordered[upper] - ordered[lower])


def summarize_us(values):
    """Distribution of ns values, reported in us."""
    present = sorted(value / 1000 for value in values if value is not None)
    if not present:
        return {"n": 0}

    median = statistics.median(present)
    mad = statistics.median(abs(value - median) for value in present)
    summary = {
        "n": len(present),
        "median": round(median, 3),
        "mean": round(statistics.fmean(present), 3),
        "sd": round(statistics.pstdev(present), 3),
        "robust_sd": round(1.4826 * mad, 3),
    }
    for quantile in (1, 5, 25, 75, 95, 99):
        summary[f"p{quantile:02d}"] = round(percentile(present, quantile / 100), 3)
    return summary


def autocorrelation(series, lag):
    pairs = [(a, b) for a, b in zip(series, series[lag:]) if a is not None and b is not None]
    if len(pairs) < 3:
        return None

    first = [a for a, _ in pairs]
    second = [b for _, b in pairs]
    if statistics.pstdev(first) == 0 or statistics.pstdev(second) == 0:
        return None
    return round(statistics.correlation(first, second), 4)


def trial_cycle_ns(rows):
    """Median time between trial starts or None for fewer than two trials."""
    starts = [row["start_offset_ns"] for row in rows]
    gaps = [b - a for a, b in zip(starts, starts[1:])]
    return statistics.median(gaps) if gaps else None


def summarize_probes(report, rows):
    """Loss, RTT and server turnaround of every probe kind the trace contains."""
    for kind in PROBE_KINDS:
        sent = [row for row in rows if row[f"{kind}_sent_ns"] is not None]
        if not sent:
            continue

        lost = sum(row[f"{kind}_user_rx_ns"] is None for row in sent)
        report["loss_rate"][kind] = round(lost / len(sent), 6)
        report["rtt_us"][kind] = summarize_us([probe_rtt(row, kind) for row in rows])
        turnarounds = [server_turnaround(row, kind) for row in rows]
        report["server_turnaround_us"][kind] = summarize_us(turnarounds)


def summarize_deltas(report, rows):
    """Oracle delta noise of each baseline layout the trace contains."""
    for baseline, kind in BASELINES.items():
        if not any(row[f"{kind}_sent_ns"] is not None for row in rows):
            continue

        deltas = oracle_deltas(rows, baseline)
        uncorrected = oracle_deltas(rows, baseline, server_correction=False)
        user_space = oracle_deltas(rows, baseline, source="user", server_correction=False)
        report["oracle_delta_us"][baseline] = {
            "kernel_server_corrected": summarize_us(deltas),
            "kernel_uncorrected": summarize_us(uncorrected),
            "user_space_uncorrected": summarize_us(user_space),
        }

        lags = (1, 10, 100)
        correlations = {str(lag): autocorrelation(deltas, lag) for lag in lags}
        report["oracle_delta_autocorrelation"][baseline] = correlations


def analyze_client(metadata, rows):
    cycle = trial_cycle_ns(rows)
    bursts = [row for row in rows if row["chaff_first_sent_ns"] is not None]
    durations = [row["chaff_last_sent_ns"] - row["chaff_first_sent_ns"] for row in bursts]
    report = {
        "label": metadata.get("label"),
        "status": metadata.get("status"),
        "timestamp_source": metadata.get("client", {}).get("timestamp_source"),
        "trials": len(rows),
        "trial_cycle_us": None if cycle is None else round(cycle / 1000, 3),
        "loss_rate": {},
        "rtt_us": {},
        "server_turnaround_us": {},
        "oracle_delta_us": {},
        "oracle_delta_autocorrelation": {},
        "client_burst_duration_us": summarize_us(durations),
    }

    summarize_probes(report, rows)
    summarize_deltas(report, rows)
    return report


def load_server_log(path):
    """Yield log records as dicts. The byte order comes from the metadata file."""
    path = Path(path)
    metadata = json.loads(Path(f"{path}.json").read_text(encoding="utf-8"))
    if metadata.get("kind") != "wan-echo-server-log" or metadata.get("record_bytes") != 24:
        raise ValueError(f"{path}.json is not a wan-echo-server-log")

    order = "<" if metadata.get("byte_order") == "little" else ">"
    record = struct.Struct(order + "IIHHHHQ")
    data = path.read_bytes()
    if len(data) % record.size:
        raise ValueError(f"{path} is truncated")

    for values in record.iter_unpack(data):
        yield dict(zip(LOG_FIELDS, values))


def finish_trial(entry, chaff_count, loaded_after):
    """Arrival pattern of one trial at the server or None if incomplete."""
    chaff = entry["chaff"]
    if len(chaff) != chaff_count or "loaded" not in entry or "baseline" not in entry:
        return None

    by_arrival = sorted(chaff, key=lambda item: item[1])
    indexes = [index for index, _ in by_arrival]
    chaff_times = [rx for _, rx in by_arrival]
    loaded_rx = entry["loaded"]
    return {
        "chaff_span_ns": chaff_times[-1] - chaff_times[0] if chaff_times else 0,
        "chaff_before_loaded": sum(rx < loaded_rx for rx in chaff_times),
        "expected_chaff_before_loaded": loaded_after,
        "adjacent_inversions": sum(1 for a, b in zip(indexes, indexes[1:]) if b < a),
        "baseline_to_loaded_ns": loaded_rx - entry["baseline"],
    }


def arrival_patterns(records, run_id, chaff_count, loaded_after, window=256):
    """Group server records by trial.

    A trial is closed once the log has moved `window` trials past it, so memory stays bounded for
    long logs.
    """
    open_trials = {}
    finished = []
    highest = -1
    for record in records:
        if record["run_id"] != run_id:
            continue

        trial = record["trial"]
        entry = open_trials.setdefault(trial, {"chaff": []})
        if record["kind"] == KIND_CODES["chaff"]:
            entry["chaff"].append((record["index"], record["rx_ns"]))
        elif record["kind"] == KIND_CODES["loaded"]:
            entry["loaded"] = record["rx_ns"]
        elif record["kind"] == KIND_CODES["baseline"]:
            entry["baseline"] = record["rx_ns"]

        if trial > highest:
            highest = trial
            for old in [key for key in open_trials if key < highest - window]:
                finished.append(finish_trial(open_trials.pop(old), chaff_count, loaded_after))

    for key in sorted(open_trials):
        finished.append(finish_trial(open_trials[key], chaff_count, loaded_after))
    return [item for item in finished if item is not None]


def share(values):
    return round(sum(values) / len(values), 6)


def summarize_arrivals(patterns, rows):
    if not patterns:
        return {"complete_trials": 0}

    sent_gaps = [
        row["loaded_sent_ns"] - row["baseline_sent_ns"]
        for row in rows
        if row["loaded_sent_ns"] is not None and row["baseline_sent_ns"] is not None
    ]
    shifts = [p["chaff_before_loaded"] - p["expected_chaff_before_loaded"] for p in patterns]
    arrival_gaps = [p["baseline_to_loaded_ns"] for p in patterns]
    return {
        "complete_trials": len(patterns),
        "chaff_span_us": summarize_us([p["chaff_span_ns"] for p in patterns]),
        "client_baseline_to_loaded_send_gap_us": summarize_us(sent_gaps),
        "server_baseline_to_loaded_arrival_gap_us": summarize_us(arrival_gaps),
        "loaded_probe_position_shift": {
            "exact": share([shift == 0 for shift in shifts]),
            "earlier": share([shift < 0 for shift in shifts]),
            "later": share([shift > 0 for shift in shifts]),
        },
        "trials_with_chaff_reordering": share([p["adjacent_inversions"] > 0 for p in patterns]),
    }


def analyze(trace, server_log=None):
    metadata, rows = load_client(trace)
    report = analyze_client(metadata, rows)
    if server_log:
        settings = metadata["settings"]
        records = load_server_log(server_log)
        chaff, loaded_after = settings["chaff"], settings["loaded_after_chaff"]
        patterns = arrival_patterns(records, metadata["run_id"], chaff, loaded_after)
        report["server_arrivals"] = summarize_arrivals(patterns, rows)
    return report


def print_summary(report):
    for baseline, values in report["oracle_delta_us"].items():
        key = "kernel_server_corrected" if SERVER_CORRECTION[baseline] else "kernel_uncorrected"
        delta = values[key]
        if not delta.get("n"):
            continue
        print(
            f"{baseline:9s} baseline: delta median {delta['median']} us, "
            f"robust SD {delta['robust_sd']} us, SD {delta['sd']} us (n {delta['n']})",
            file=sys.stderr,
        )


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("trace", help="client output prefix or its .csv or .json")
    parser.add_argument("--server-log", help="wan_echo_server binary log")
    parser.add_argument("--output", type=Path, help="write the report as JSON")
    parser.add_argument("--overwrite", action="store_true")
    args = parser.parse_args(argv)
    if args.output and args.output.exists() and not args.overwrite:
        parser.error(f"output already exists: {args.output}")

    try:
        report = analyze(args.trace, args.server_log)
    except (OSError, ValueError, KeyError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1

    encoded = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(encoded, encoding="utf-8", newline="\n")
    else:
        sys.stdout.write(encoded)

    print_summary(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
