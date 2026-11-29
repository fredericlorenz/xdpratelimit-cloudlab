#!/usr/bin/env python3

import re
import sys


def ordered_bnxt_irq_numbers(
    interrupts: str,
    interface: str,
    pci_address: str,
    allowed_irqs: set[int],
) -> list[int]:
    """Return truncated bnxt_en TxRx IRQs in queue order.

    Long interface names truncate bnxt_en's queue suffix. The driver's queue
    map indices increase with MSI-X vector indices; filtering to TxRx vectors
    and sorting by that index excludes the interleaved bnxt_re vectors.
    """
    controller = f"IR-PCI-MSIX-{pci_address}"
    truncated_name = f"{interface}-TxRx-"
    vectors = []

    for line in interrupts.splitlines():
        fields = line.split()
        if len(fields) < 4:
            continue
        if fields[-3] != controller or fields[-1] != truncated_name:
            continue

        irq_match = re.fullmatch(r"(\d+):", fields[0])
        vector_match = re.fullmatch(r"(\d+)-edge", fields[-2])
        if not irq_match or not vector_match:
            raise ValueError(f"cannot parse Broadcom MSI-X interrupt: {line}")

        irq = int(irq_match.group(1))
        if irq in allowed_irqs:
            vectors.append((int(vector_match.group(1)), irq))

    if len({vector for vector, _ in vectors}) != len(vectors):
        raise ValueError("duplicate Broadcom MSI-X vector indices")
    if len({irq for _, irq in vectors}) != len(vectors):
        raise ValueError("duplicate Broadcom IRQ numbers")

    return [irq for _, irq in sorted(vectors)]


def main() -> int:
    if len(sys.argv) < 6:
        print(
            "usage: irq_mapping.py interface pci_address queue_count "
            "at-least|exact irq [irq ...]",
            file=sys.stderr,
        )
        return 2

    interface, pci_address = sys.argv[1:3]
    try:
        queue_count = int(sys.argv[3])
        mode = sys.argv[4]
        allowed_irqs = {int(irq) for irq in sys.argv[5:]}
        if queue_count < 1 or mode not in {"at-least", "exact"}:
            raise ValueError("invalid queue count or mapping mode")

        with open("/proc/interrupts", encoding="utf-8") as interrupts_file:
            ordered_irqs = ordered_bnxt_irq_numbers(
                interrupts_file.read(),
                interface,
                pci_address,
                allowed_irqs,
            )
        if mode == "exact" and len(ordered_irqs) != queue_count:
            raise ValueError(
                f"expected {queue_count} Broadcom TxRx IRQs after channel setup, "
                f"found {len(ordered_irqs)}"
            )
        if mode == "at-least" and len(ordered_irqs) < queue_count:
            raise ValueError(
                f"expected at least {queue_count} Broadcom TxRx IRQs, "
                f"found {len(ordered_irqs)}"
            )
    except (OSError, ValueError) as error:
        print(f"cannot map Broadcom queue IRQs: {error}", file=sys.stderr)
        return 1

    for irq in ordered_irqs[:queue_count]:
        print(irq)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
