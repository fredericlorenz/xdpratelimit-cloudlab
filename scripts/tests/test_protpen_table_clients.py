import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from protpen_table_clients import MAGIC, PACKET, compare, load_config


def timed_trial():
    """Client reports in which the first client loses seconds 10 to 12, plus 20000 load packets."""
    root = Path(__file__).resolve().parents[2]
    config, digest = load_config(
        root / "configs/cloudlab/mlx5/mitigations/protpen-table-clients.yaml"
    )
    sources = [item["source"] for item in config["clients"]]
    sent_bins = {source: [1] * 30 for source in sources}
    received_bins = {source: [1] * 30 for source in sources}
    for second in (10, 11, 12):
        received_bins[sources[0]][second] = 0
    sent = {
        "version": 2,
        "kind": "protpen-table-client-sent",
        "trial_id": 7,
        "config_sha256": digest,
        "start_monotonic_ns": 100_000_000_000,
        "elapsed_ns": 30_000_000_000,
        "counts": dict.fromkeys(sources, 30),
        "by_second": sent_bins,
    }
    received = {
        "version": 2,
        "kind": "protpen-table-client-received",
        "trial_id": 7,
        "config_sha256": digest,
        "unexpected": 0,
        "counts": {source: sum(received_bins[source]) for source in sources},
        "by_second": received_bins,
    }
    xdp = {
        "kind": "protpen-table-live-nic",
        "totals": {"rx": 20120, "bypassed": 0, "passed": 117, "dropped": 20003},
        "clients": {
            source: {
                "passed": received["counts"][source],
                "dropped": 30 - received["counts"][source],
            }
            for source in sources
        },
    }
    return config, digest, sent, received, xdp, sources


class ClientWorkloadTests(unittest.TestCase):
    def test_packet_carries_sender_second(self):
        self.assertEqual(PACKET.unpack(PACKET.pack(MAGIC, 7, 42, 11)), (MAGIC, 7, 42, 11))

    def test_pressure_window_and_per_second_service(self):
        config, digest, sent, received, xdp, sources = timed_trial()
        pressure = {
            "kind": "protpen-table-paced-pressure",
            "trial_id": 7,
            "configuration": {
                "profile": "random",
                "victim_ip": "10.77.0.1",
                "sender_ip": "10.77.0.2",
                "keys": 20000,
                "packets_per_key": 1,
                "rate_pps": 10000,
                "destination_port": 12346,
                "workers": 1,
            },
            "sent": 20000,
            "start_monotonic_ns": 110_200_000_000,
            "end_monotonic_ns": 112_300_000_000,
        }
        report = compare(config, digest, sent, received, xdp, pressure=pressure)
        self.assertEqual(report["pressure"]["overlapping_seconds"], [10, 11, 12])
        self.assertEqual(report["clients"][0]["received_by_second"][11], 0)
        self.assertEqual(report["clients"][0]["windows"]["overlap"]["service_fraction"], 0)
        self.assertEqual(report["pressure"]["xdp_dropped"], 20000)
        self.assertEqual(report["xdp_packet_accounting"], "matched")
        bad = {**pressure, "start_monotonic_ns": 101_000_000_000}
        with self.assertRaisesRegex(ValueError, "outside client window"):
            compare(config, digest, sent, received, xdp, pressure=bad)
        received["by_second"][sources[0]][11] = 1
        with self.assertRaisesRegex(ValueError, "time bins disagree"):
            compare(config, digest, sent, received, xdp, pressure=pressure)

    def test_known_key_attack_window_and_decisions(self):
        config, digest, sent, received, xdp, _ = timed_trial()
        attack = {
            "schema_version": 2,
            "trial_id": 7,
            "target_source": "10.77.0.2",
            "chaff_profile": "steered",
            "within_deadline": True,
            "warmup_sent": 11,
            "chaff_sent": 19_779,
            "during_sent": 10,
            "retry_sent": 200,
            "start_ns": 110_200_000_000,
            "retry_end_ns": 112_300_000_000,
        }
        report = compare(config, digest, sent, received, xdp, attack)
        self.assertEqual([10, 11, 12], report["attack"]["overlapping_seconds"])
        self.assertEqual(0, report["clients"][0]["windows"]["overlap"]["service_fraction"])
        self.assertEqual(
            (0, 20000), (report["attack"]["xdp_passed"], report["attack"]["xdp_dropped"])
        )

    def test_checked_in_mix_and_per_client_service(self):
        root = Path(__file__).resolve().parents[2]
        path = root / "configs/cloudlab/mlx5/mitigations/protpen-table-clients.yaml"
        config, digest = load_config(path)
        self.assertEqual(len(config["clients"]), 4)
        sources = [client["source"] for client in config["clients"]]

        sent = {
            "kind": "protpen-table-client-sent",
            "trial_id": 7,
            "config_sha256": digest,
            "elapsed_ns": 1000000000,
            "counts": dict.fromkeys(sources, 10),
        }
        received = {
            "kind": "protpen-table-client-received",
            "trial_id": 7,
            "config_sha256": digest,
            "unexpected": 0,
            "counts": dict.fromkeys(sources, 8),
        }

        observations = {source: {"passed": 8, "dropped": 2} for source in sources}
        report = compare(
            config,
            digest,
            sent,
            received,
            {
                "kind": "protpen-table-live-nic",
                "totals": {"rx": 41, "bypassed": 1, "passed": 32},
                "clients": observations,
            },
        )
        self.assertTrue(all(client["service_fraction"] == 0.8 for client in report["clients"]))
        self.assertEqual(report["xdp_packet_accounting"], "matched")
        self.assertEqual(report["clients"][0]["xdp_dropped"], 2)

        attack = {
            "schema_version": 2,
            "trial_id": 7,
            "target_source": "10.77.0.2",
            "chaff_profile": "steered",
            "within_deadline": True,
            "warmup_sent": 11,
            "chaff_sent": 512,
            "retry_sent": 1,
        }

        combined = compare(
            config,
            digest,
            sent,
            received,
            {
                "kind": "protpen-table-live-nic",
                "totals": {"rx": 565, "bypassed": 1, "passed": 42},
                "clients": observations,
            },
            attack,
        )
        self.assertEqual(combined["attack_packets"], 524)

        observations[sources[0]]["dropped"] = 3
        with self.assertRaisesRegex(ValueError, "client XDP decisions disagree"):
            compare(
                config,
                digest,
                sent,
                received,
                {
                    "kind": "protpen-table-live-nic",
                    "totals": {"rx": 565, "bypassed": 1, "passed": 42},
                    "clients": observations,
                },
                attack,
            )

        observations[sources[0]]["dropped"] = 2
        with self.assertRaisesRegex(ValueError, "XDP packet counts disagree"):
            compare(
                config,
                digest,
                sent,
                received,
                {
                    "kind": "protpen-table-live-nic",
                    "totals": {"rx": 40, "bypassed": 1, "passed": 32},
                    "clients": observations,
                },
            )

        received["counts"][sources[0]] = 11
        with self.assertRaisesRegex(ValueError, "invalid packet counts"):
            compare(config, digest, sent, received)

    def test_duplicate_sources_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "clients.yaml"
            path.write_text(
                "version: 1\nkind: protpen-table-clients\n"
                "victim_ip: 10.77.0.1\nservice_port: 12345\n"
                "validation_port: 1234\nduration_seconds: 1\nclients:\n"
                "  - {source: 10.77.0.2, class: normal, period_ms: 100, packets_per_period: 1}\n"
                "  - {source: 10.77.0.2, class: normal, period_ms: 100, packets_per_period: 1}\n"
            )
            with self.assertRaisesRegex(ValueError, "distinct"):
                load_config(path)
