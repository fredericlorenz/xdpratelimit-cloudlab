# RSS-aware traffic generator

`trafficgen` sends raw IPv4 traffic for the RSS-steered XDP LRU eviction experiment. It predicts receive queues from a victim's RSS configuration, generates queue-matching tuples and can run target warm-up, chaff insertion and target retry as one timed trial.

Use it only on an isolated experiment interface. Transmission requires root or `CAP_NET_RAW`. `--dry-run` does not open a raw socket.

## Supported profiles

| Profile | Purpose |
|---|---|
| `probe` | Send a deterministic target flow. |
| `random` | Send disposable keys without queue steering. |
| `steered` | Find disposable tuples for a selected RX queue. |
| `attack` | Run warm-up, steered or random chaff, and retry. |
| `timing` | Measure echo RTTs behind same-queue and different-queue bursts. |
| `collateral` | Generate separate sources for collateral-eviction measurements. |

Standalone profiles support source-address or flow keys and UDP or TCP packets. The audited `attack` workflow currently targets a source-address limiter. RSS prediction supports IPv4 four-tuple Toeplitz hashing with either no input transformation or symmetric OR-XOR. Packets carry a 16-byte zero payload by default. `--packet-size` sets the IPv4 packet size up to 1500 bytes.

## Build and test

```sh
cd attacker/trafficgen
make
make test       # Python unit tests
```

Run `./trafficgen --help` for all options.

## Export RSS configuration

After the final XDP attachment and RSS configuration, run the following from the repository root on the victim to export the current key and indirection table:

```sh
sudo ethtool -X "$IFACE" equal 4
sudo ethtool -n "$IFACE" rx-flow-hash udp4
sudo ethtool -x "$IFACE" | python3 attacker/trafficgen/extract_rss.py > /tmp/rss.conf
```

Linux 6.8 mlx5 enables symmetric OR-XOR without reporting it through older `ethtool` versions. Use the explicit override on that platform:

```sh
sudo ethtool -x "$IFACE" | python3 attacker/trafficgen/extract_rss.py --input-transform symmetric-or-xor > /tmp/rss.conf
```

Copy the generated file to the attacker through the management network. Do not reuse a checked-in or previous-boot configuration. Validate predicted placement against the victim's `rl_queue_stats` before collecting attack results.

## Queue-steering check

```sh
export IFACE=$(ip -o -4 addr show | awk '$4 ~ /^10\.77\.0\.2\// {print $2; exit}')

sudo ./trafficgen --interface "$IFACE" --profile steered --target-queue 2 --keys 64 --pkts-per-key 1 --rss-file rss.conf
```

The victim should observe all 64 packets on queue 2. If they are distributed, first check the RSS key, table, input transformation, hash fields, IRQ affinity and RPS.

## Eviction trial

Start a fresh audited limiter on the victim and copy its `TRIAL_ID` to the attacker. Inspect the planned tuples before transmitting:

```sh
sudo ./trafficgen --profile attack --interface "$IFACE" --rss-file rss.conf --keys 256 --pkts-per-key 2 --warmup-pkts 11 --retry-pkts 1 --deadline-ms 900 --trial-id "$TRIAL_ID" --dry-run
```

Run the trial and save its sender-side summary:

```sh
sudo ./trafficgen --profile attack --chaff steered --interface "$IFACE" --rss-file rss.conf --keys 256 --pkts-per-key 2 --warmup-pkts 11 --retry-pkts 1 --deadline-ms 900 --trial-id "$TRIAL_ID" --summary "attack-${TRIAL_ID}.json"
```

For the matched baseline, attach a fresh victim with a new trial ID and change only `--chaff steered` to `--chaff random`. Transfer summaries through the management network so that the target source does not add packets to the experiment interface. See the [victim README](../../victim/ratelimit/README.md) for evidence capture and verification.

The default source-address chaff range is covered by `10.100.0.0/16`; collateral traffic uses `10.200.0.0/16`. Install blackhole routes for these ranges on the victim to prevent replies from leaving through another interface.

## RTT timing oracle

The `timing` profile tests whether a burst delays a UDP echo probe more when both arrive on the same RX queue. It needs an echo endpoint on the victim at `--dport`. Each trial measures a baseline probe, then a loaded probe sent within a burst to the closed `--burst-dport`. Bursts are steered to the probe's queue or to another queue in random order, which requires `--rss-file`. With `--blind-candidates`, every trial instead measures one fresh unsteered key, and RSS labels are only recorded for evaluation.

`--summary` writes schema 4 JSON. Each sample holds user-space RTTs and kernel RTTs from `SO_TIMESTAMPNS`. The kernel RTTs exclude the time a reply waits while the burst is still being sent. Run `./trafficgen --help` for the remaining timing options. `analyze_timing.py SUMMARY` compares the RTT delays and losses of both classes with permutation and Fisher tests and `--expect-effect` makes it exit with 1 when no effect is found. `rank_timing_candidates.py` ranks a blind candidate pool from repeated runs or passes and writes the selected candidates as a replay schedule. With `--wan-trace`, it first adds the noise of a `wan_burst_client` trace to every observation in measurement order. Inspect the candidates before transmitting:

```sh
./trafficgen --profile timing --rss-file rss.conf --blind-candidates --fresh-keys --keys 1 --pkts-per-key 64 --trials 200 --dry-run
```
