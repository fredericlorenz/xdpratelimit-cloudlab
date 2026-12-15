import ipaddress
import unittest
from types import SimpleNamespace

from no_key_attack.rank_generalization import fit_source_projection
from no_key_attack.rank_generalization_experiment import (
    build_holdouts,
    run_comparison,
)


def model():
    base_suffix = 0x5A5A
    base_port = 40000
    rows = []

    for source_delta in [0, *(1 << bit for bit in range(16))]:
        suffix = base_suffix ^ source_delta
        rows.append(
            {
                "source": str(ipaddress.IPv4Address(0x0A640000 | suffix)),
                "source_port": base_port ^ source_delta,
                "destination_port": 1235,
            }
        )

    return fit_source_projection(rows, "10.100.0.0/16")


class FakeOracle:
    def __init__(self):
        self.trials = []

    def trial(self, flows, label):
        admitted = label.startswith("predicted-")
        self.trials.append(
            {
                "keys": len(flows),
                "admitted": admitted,
                "retry_elapsed_ms": 4.5,
            }
        )
        return admitted


class RankGeneralizationExperimentTests(unittest.TestCase):
    def test_builds_disjoint_predicted_and_control_schedules(self):
        holdouts, schedules = build_holdouts(model(), [7, 8], [31, 32])
        all_sources = [source for holdout in holdouts for source in holdout["sources"]]

        self.assertEqual(4, len(holdouts))
        self.assertEqual(8, len(schedules))
        self.assertEqual(30, len(set(all_sources)))
        self.assertTrue(all(len(schedule["flows"]) == schedule["count"] for schedule in schedules))

    def test_interleaves_and_records_each_schedule(self):
        holdouts, schedules = build_holdouts(model(), [7], [31, 32])
        args = SimpleNamespace(seed=707, repeats=2)
        result = {"holdouts": holdouts, "trials": [], "status": "running"}

        run_comparison(args, FakeOracle(), schedules, result)

        self.assertEqual("complete", result["status"])
        self.assertEqual(8, len(result["trials"]))
        self.assertEqual(
            4, sum(row["admitted"] for row in result["trials"] if row["kind"] == "predicted")
        )
        self.assertFalse(
            any(row["admitted"] for row in result["trials"] if row["kind"] == "control")
        )


if __name__ == "__main__":
    unittest.main()
