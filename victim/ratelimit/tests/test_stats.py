"""bpftool dump shapes, including ambiguous name-based dumps."""

import sys
import struct
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from stats import FIELDS, map_entries, counters


class MapEntriesTests(unittest.TestCase):
    def test_plain_and_single_wrapped_dump(self):
        entries = [{"key": ["0x00"] * 4, "values": []}]
        self.assertEqual(map_entries(entries), entries)
        self.assertEqual(map_entries([{"elements": entries}]), entries)
        self.assertEqual(map_entries({"elements": entries}), entries)

    def test_multiple_maps_are_not_silently_combined(self):
        with self.assertRaisesRegex(ValueError, "multiple maps matched"):
            map_entries([{"elements": []}, {"elements": []}])

    def test_unexpected_shape_has_actionable_error(self):
        with self.assertRaisesRegex(ValueError, "dump by map ID"):
            map_entries([{"error": "map unavailable"}])

    def test_old_and_extended_counter_values(self):
        old = counters(struct.pack("=8Q", *range(8)))
        new = counters(struct.pack("=13Q", *range(13)))
        self.assertEqual(list(old), list(FIELDS))
        self.assertEqual(old["sketch_rate_drop"], 0)
        self.assertEqual(new["sketch_rate_drop"], 10)


if __name__ == "__main__":
    unittest.main()
