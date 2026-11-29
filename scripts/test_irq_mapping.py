#!/usr/bin/env python3

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "remote"))
import irq_mapping


class BroadcomIrqMappingTests(unittest.TestCase):
    def test_orders_truncated_txrx_irqs_by_msix_vector_and_ignores_rdma(self):
        lines = [
            "115: 0 IR-PCI-MSIX-0000:01:00.1 1-edge bnxt_re-nq-0@pci:0000:01:00.1",
            "123: 0 IR-PCI-MSIX-0000:01:00.1 9-edge enp1s0f1np1-TxRx-",
            "116: 0 IR-PCI-MSIX-0000:01:00.1 2-edge bnxt_re-nq-1@pci:0000:01:00.1",
            "124: 0 IR-PCI-MSIX-0000:01:00.1 10-edge enp1s0f1np1-TxRx-",
            "125: 0 IR-PCI-MSIX-0000:01:00.1 11-edge enp1s0f1np1-TxRx-",
            "126: 0 IR-PCI-MSIX-0000:01:00.1 12-edge enp1s0f1np1-TxRx-",
            "127: 0 IR-PCI-MSIX-0000:01:00.0 13-edge enp1s0f1np1-TxRx-",
        ]

        mapped = irq_mapping.ordered_bnxt_irq_numbers(
            "\n".join(lines),
            "enp1s0f1np1",
            "0000:01:00.1",
            {115, 116, 123, 124, 125, 126},
        )

        self.assertEqual([123, 124, 125, 126], mapped)

    def test_rejects_duplicate_msix_vector_indices(self):
        lines = [
            "123: 0 IR-PCI-MSIX-0000:01:00.1 9-edge enp1s0f1np1-TxRx-",
            "124: 0 IR-PCI-MSIX-0000:01:00.1 9-edge enp1s0f1np1-TxRx-",
        ]

        with self.assertRaisesRegex(ValueError, "duplicate Broadcom MSI-X"):
            irq_mapping.ordered_bnxt_irq_numbers(
                "\n".join(lines),
                "enp1s0f1np1",
                "0000:01:00.1",
                {123, 124},
            )


if __name__ == "__main__":
    unittest.main()
