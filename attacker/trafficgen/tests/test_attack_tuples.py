"""Offline checks of the attack's chaff and prefill tuples."""

import ipaddress
import subprocess
import tempfile
import unittest
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
KEY = bytes.fromhex(
    "6d5a56da255b0ec24167253d43a38fb0d0ca2bcbae7b30b477cb2da38030f20c6a42b73bbeac01fa"
)
HARNESS = r"""
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "trafficgen.h"
int main(int argc, char **argv) {
    struct rss_config rss;
    struct tg_options opts = {0};
    struct flow_tuple tuples[64];
    if (argc != 4 || rss_load_file(argv[3], &rss)) return 1;
    opts.src_ip_be = inet_addr("10.77.0.2");
    opts.dst_ip_be = inet_addr("10.77.0.1");
    opts.base_dport = 1234;
    opts.key_mode = TG_KEY_SOURCE;
    opts.proto = TG_PROTO_UDP;
    opts.target_queue = 1;
    opts.num_keys = 64;
    opts.flow_seed = (uint32_t)strtoul(argv[2], NULL, 10);
    opts.prefill_sources = 64;
    if (strcmp(argv[1], "prefill") == 0) {
        if (generate_prefill_tuples(&opts, &rss, tuples)) return 1;
        for (int i = 0; i < 64; i++)
            printf("%u %u\n", ntohl(tuples[i].saddr_be), tuples[i].predicted_queue);
        return 0;
    }
    if (find_profile(argv[1])->generate_tuples(&opts, &rss, tuples)) return 1;
    for (int i = 0; i < 64; i++)
        printf("%u %u\n", ntohs(tuples[i].sport_be), tuples[i].predicted_queue);
    return 0;
}
"""


class AttackTupleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.work = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.work.cleanup)
        path = Path(cls.work.name)
        (path / "harness.c").write_text(HARNESS)
        (path / "rss.conf").write_text(
            f"key={KEY.hex(':')}\nindir=" + ",".join(str(i % 4) for i in range(128)) + "\n"
        )
        subprocess.run(
            ["cc", "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-I", str(BASE)]
            + [str(path / "harness.c"), str(BASE / "profiles.c"), str(BASE / "rss.c")]
            + ["-o", str(path / "harness")],
            check=True,
        )
        cls.path = path

    def tuples(self, profile, seed):
        result = subprocess.run(
            [str(self.path / "harness"), profile, str(seed), str(self.path / "rss.conf")],
            check=True,
            capture_output=True,
            text=True,
        )
        return [tuple(map(int, line.split())) for line in result.stdout.splitlines()]

    def test_seed_zero_keeps_the_historical_random_ports(self):
        self.assertEqual(list(range(10000, 10064)), [p for p, _ in self.tuples("random", 0)])

    def test_seeds_move_random_chaff_and_keep_steered_chaff_on_the_target_queue(self):
        random_queues = {
            seed: [queue for _, queue in self.tuples("random", seed)] for seed in (0, 5)
        }
        self.assertNotEqual(random_queues[0], random_queues[5])

        steered = self.tuples("steered", 5)
        self.assertNotEqual([p for p, _ in self.tuples("steered", 0)], [p for p, _ in steered])
        self.assertEqual({1}, {queue for _, queue in steered})

    def test_prefill_sources_are_distinct_and_on_the_target_queue(self):
        prefill = self.tuples("prefill", 1)
        network = ipaddress.ip_network("10.200.0.0/16")
        self.assertTrue(all(ipaddress.ip_address(address) in network for address, _ in prefill))
        self.assertEqual(64, len({address for address, _ in prefill}))
        self.assertEqual({1}, {queue for _, queue in prefill})


if __name__ == "__main__":
    unittest.main()
