import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from protpen_table_clients import compare, load_config


class ClientWorkloadTests(unittest.TestCase):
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
