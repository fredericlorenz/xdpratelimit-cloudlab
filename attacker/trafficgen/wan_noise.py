"""Measured WAN noise for RTT observations taken on the LAN.

The noise series come from wan_burst_client traces, read with wan/analyze_wan_bursts.py. Adding them
in measurement order ranks a LAN measurement as if it had crossed that path.
"""

import hashlib
import importlib.util
import random
from dataclasses import dataclass
from pathlib import Path

WAN_BASELINES = ("waited", "pipelined")
WAN_TOOLS = Path(__file__).resolve().parents[2] / "wan" / "analyze_wan_bursts.py"


@dataclass(frozen=True)
class WanNoise:
    traces: list  # Label, sha256 and noise series of each trace
    baseline: str
    seed: int = 0
    scale: float = 1.0


def wan_tools():
    """The WAN analysis module, which lives outside this package."""
    spec = importlib.util.spec_from_file_location("analyze_wan_bursts", WAN_TOOLS)
    if spec is None or not WAN_TOOLS.exists():
        raise ValueError(f"WAN analysis tools not found at {WAN_TOOLS}")

    tools = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tools)
    return tools


def load_wan_traces(paths, baseline):
    """Label, sha256 and loaded-minus-baseline series in ns (None if lost) of each trace."""
    if baseline not in WAN_BASELINES:
        raise ValueError(f"WAN baseline must be one of {WAN_BASELINES}")

    tools = wan_tools()
    correction = tools.SERVER_CORRECTION[baseline]
    traces = []
    for path in paths:
        metadata, rows = tools.load_client(path)
        has_waited = metadata.get("settings", {}).get("waited_baseline", True)
        if baseline == "waited" and not has_waited:
            raise ValueError(f"{path} has no waited baseline")

        series = tools.oracle_deltas(rows, baseline, server_correction=correction)
        trace_csv = Path(tools.trace_prefix(path) + ".csv")
        digest = hashlib.sha256(trace_csv.read_bytes()).hexdigest()
        traces.append({"label": metadata.get("label"), "sha256": digest, "series": series})
    return traces


def add_wan_noise(runs, noise):
    """Adds one WAN noise value to every observation. Returns the noisy runs and a report.

    Runs are taken in the order given and their trials in trial order, so observations measured
    back to back receive consecutive noise values and keep the trace's correlation. A lost noise
    value drops the observation.
    """
    timeline = sorted(
        (run_index, trial, key)
        for run_index, (_, rows) in enumerate(runs)
        for key, row in rows.items()
        for trial, _ in row["observations"]
    )
    needed = len(timeline)
    usable = [trace for trace in noise.traces if len(trace["series"]) >= needed]
    if not usable:
        raise ValueError(f"no WAN trace has the {needed} trials this measurement needs")

    rng = random.Random(noise.seed)
    trace = rng.choice(usable)
    start = rng.randrange(len(trace["series"]) - needed + 1)
    series = {item: trace["series"][start + index] for index, item in enumerate(timeline)}

    lost = 0
    noisy_runs = []
    for run_index, (queue, rows) in enumerate(runs):
        noisy_rows = {}
        for key, row in rows.items():
            observations = []
            for trial, delta in row["observations"]:
                value = series[(run_index, trial, key)]
                if value is None:
                    lost += 1
                else:
                    observations.append((trial, delta + noise.scale * value))

            noisy_rows[key] = {"observations": observations, "same_queue": row["same_queue"]}
        noisy_runs.append((queue, noisy_rows))

    report = {
        "trace": trace["label"],
        "trace_sha256": trace["sha256"],
        "baseline": noise.baseline,
        "scale": noise.scale,
        "seed": noise.seed,
        "start_trial": start,
        "observations": needed,
        "lost_observations": lost,
    }
    return noisy_runs, report
