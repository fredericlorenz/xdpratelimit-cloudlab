#!/usr/bin/env python3

import json
import random
import struct
import tempfile
import unittest
from pathlib import Path

import analyze_wan_bursts as analysis

RUN_ID = 77


def probe(sent, rtt, turnaround=20_000):
    """Fields of one probe in CSV order. An rtt of None means the reply was lost."""
    if rtt is None:
        return [sent, None, None, None, None]

    server_rx = 5_000_000_000 + sent
    return [sent, sent + rtt, sent + rtt + 30_000, server_rx, server_rx + turnaround]


def write_trace(directory, trials, kind="wan-burst-trace"):
    """Writes a trace from (waited, baseline, loaded) RTTs in ns per trial."""
    lines = [",".join(analysis.CSV_COLUMNS)]
    for trial, (waited_rtt, baseline_rtt, loaded_rtt) in enumerate(trials):
        start = trial * 5_000_000
        base = 1_000_000_000_000 + start
        fields = [trial, start] + probe(base, waited_rtt)
        fields += probe(base + 40_000_000, baseline_rtt) + probe(base + 40_080_000, loaded_rtt)
        fields += [16, base + 40_001_000, base + 40_160_000]
        lines.append(",".join("" if value is None else str(value) for value in fields))

    prefix = Path(directory) / "trace"
    Path(f"{prefix}.csv").write_text("\n".join(lines) + "\n", encoding="utf-8")
    metadata = {"kind": kind, "label": "test", "status": "complete", "run_id": RUN_ID}
    Path(f"{prefix}.json").write_text(json.dumps(metadata), encoding="utf-8")
    return prefix


class AnalyzeWanBurstsTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = temporary.name

    def test_deltas_subtract_server_turnaround_and_skip_lost_probes(self):
        # Traces recorded before the client was renamed carry the old kind
        trials = [(34_000_000, 34_100_000, 34_150_000), (34_000_000, None, 34_150_000)]
        prefix = write_trace(self.directory, trials, kind="wan-train-trace")
        _, rows = analysis.load_client(f"{prefix}.csv")

        # The turnaround is the same for every probe, so it cancels in the delta
        self.assertEqual([50_000, None], analysis.oracle_deltas(rows, "pipelined"))
        self.assertEqual([150_000, 150_000], analysis.oracle_deltas(rows, "waited"))

        corrected = analysis.probe_rtt(rows[0], "baseline")
        uncorrected = analysis.probe_rtt(rows[0], "baseline", server_correction=False)
        self.assertEqual(34_100_000 - 20_000, corrected)
        self.assertEqual(34_100_000, uncorrected)

    def test_report_covers_both_baseline_layouts(self):
        rng = random.Random(3)
        trials = []
        for _ in range(200):
            waited = 34_000_000 + rng.randrange(-500_000, 500_000)
            baseline = 34_000_000 + rng.randrange(-20_000, 20_000)
            trials.append((waited, baseline, baseline + 60_000 + rng.randrange(-10_000, 10_000)))

        report = analysis.analyze(write_trace(self.directory, trials))

        waited = report["oracle_delta_us"]["waited"]["kernel_server_corrected"]
        pipelined = report["oracle_delta_us"]["pipelined"]["kernel_server_corrected"]
        self.assertEqual(200, pipelined["n"])
        self.assertAlmostEqual(60, pipelined["median"], delta=3)
        self.assertGreater(waited["sd"], 10 * pipelined["sd"])

        self.assertEqual(5000.0, report["trial_cycle_us"])
        self.assertEqual(0.0, report["loss_rate"]["loaded"])

    def test_server_log_arrival_pattern(self):
        record = struct.Struct("<IIHHHHQ")
        records = [
            (RUN_ID, 0, 1, 0, 1, 1, 1_000),  # Baseline
            (RUN_ID, 0, 3, 0, 2, 0, 1_100),  # Chaff 0
            (RUN_ID, 0, 3, 1, 2, 0, 1_300),  # Chaff 1 arrives after the loaded probe
            (RUN_ID, 0, 2, 0, 1, 1, 1_200),  # Loaded probe
            (RUN_ID, 0, 3, 3, 2, 0, 1_400),  # Chaff 3 before chaff 2 is a reordering
            (RUN_ID, 0, 3, 2, 2, 0, 1_500),
            (RUN_ID + 1, 0, 3, 0, 2, 0, 9_999),  # Another run is ignored
        ]
        log = Path(self.directory) / "server.log"
        log.write_bytes(b"".join(record.pack(*values) for values in records))
        metadata = {"kind": "wan-echo-server-log", "record_bytes": 24, "byte_order": "little"}
        Path(f"{log}.json").write_text(json.dumps(metadata), encoding="utf-8")

        loaded = analysis.load_server_log(log)
        patterns = analysis.arrival_patterns(loaded, RUN_ID, chaff_count=4, loaded_after=2)

        self.assertEqual(1, len(patterns))
        self.assertEqual(400, patterns[0]["chaff_span_ns"])
        self.assertEqual(1, patterns[0]["chaff_before_loaded"])
        self.assertEqual(1, patterns[0]["adjacent_inversions"])
        self.assertEqual(200, patterns[0]["baseline_to_loaded_ns"])


if __name__ == "__main__":
    unittest.main()
