# CloudLab mlx5 unknown-key RTT timing studies

The configs expect a ConnectX-5 victim, so select `c6525-25g` for both nodes. Run a plan first, then the selected config from a controller with management SSH to both nodes:

```sh
python3 scripts/run_trial.py --victim cl-victim --attacker cl-sender \
  --config configs/cloudlab/mlx5/timing/CONFIG.yaml --plan
```

Remove `--plan` to collect data. A 256-candidate run takes about 10 s from a controller on a third node that shares its SSH connections (`ControlMaster auto` and `ControlPersist 10m` in its SSH config) and about 6 s with the controller on the victim.

Each run measures a pool of blind candidates, fresh sources whose RSS queue the attacker does not know. For every candidate it sends a baseline probe to an echo endpoint on the victim, then the candidate's chaff burst with a second probe inside it. Candidates that share the probe's queue should show a larger RTT shift. `timing-analysis.json` holds `auc_same_greater` and `median_effect_us`. `placement-verification.json` checks every predicted queue against the victim's counters. A `passed` run means valid placement, not a detected effect.

## Shared settings

Every config uses the same operating point and varies one setting from it:
- 16 chaff packets per candidate at 100 kpps, with the probe after the first 8
- kernel receive timestamps (`rtt_source: kernel`), because the user-space RTT also counts the rest of the burst being sent
- 640 prefill keys, so every receive CPU's 16-entry LRU is full before the first candidate
- a shuffled candidate order per run (`order_seed`), so drift cannot favour the same candidates in every repeat
- the candidate pools of `timing.seed` 805, 806 and 807 in `10.101-10.103.0.0/16`, inside the `10.100.0.0/14` blackhole. `lan-rtt-ranking.yaml` adds pools 808 to 814, which reuse the four networks of `10.(100 + seed % 4).0.0/16` with their own source ports and RSS keys
- a seeded RSS key per pool (`rss.key: seeded`), derived from `timing.seed`, so every arm of a pool and its replays share one key and the key left by earlier runs does not matter

The compared settings alternate run by run (pool by pool where netem, the queue count, the limiter rate or the capacity changes), so drift affects every arm alike.

## Studies

| Config | Facet | Question | Runs |
|---|---|---|---|
| `lan-rtt-ranking.yaml` | Outcome | Do the top-ranked candidates of a 256-candidate pool evict the target, while random sets of the same size do not? | 100 |
| `lan-rtt-burst-size.yaml` | Attacker | How does the shift grow from 2 to 32 packets per candidate? | 60 |
| `lan-rtt-probe-placement.yaml` | Attacker | Does a probe inside the burst see more than a probe after it? | 24 |
| `lan-rtt-pacing.yaml` | Path | Does the shift survive a burst spread over up to 750 µs? | 60 |
| `lan-rtt-probe-queue.yaml` | Target | Does the shift appear on every probe queue? | 48 |
| `lan-rtt-idle-states.yaml` | Victim | Do deep CPU idle states cause the shift to reverse at slow pacing? | 24 |
| `lan-rtt-queue-count.yaml` | Victim | Does the shift persist with 8 instead of 4 receive queues? | 24 |
| `lan-rtt-rate.yaml` | Limiter | How does the limiter's rate change the measurement when the probes stay within it and do idle states explain it at 10 packets/s? | 60 |
| `lan-rtt-capacity.yaml` | Limiter | Does ranking still find an evicting set with 64, 256 or 1024 entries per CPU and what does it cost? | 90 |
| `lan-rtt-common-lru.yaml` | Limiter | Does ranking still pay off when all receive CPUs share one 64-entry LRU? | 30 |
| `lan-rtt-background.yaml` | Victim | Does background traffic on the victim hide the shift? | 48 |
| `lan-rtt-map-insertion.yaml` | Mechanism | Does the shift need a limiter insertion? | 24 |
| `lan-rtt-xdp-drop.yaml` | Mechanism | Does the shift need the chaff to pass XDP into the network stack? | 24 |
| `lan-rtt-no-xdp.yaml` | Mechanism | Does the shift need XDP at all? | 24 |
| `wan-rtt-emulation-check.yaml` | Emulation | Does emulated delay without jitter change the measurement? | 12 |
| `wan-rtt-ranking.yaml` | WAN | Does ranking still find evicting candidates behind a 34 ms round trip with jitter? | 36 |
| `wan-rtt-loaded-probes.yaml` | WAN | Do three loaded probes per trial recover the shift that return jitter hides? | 24 |

`configs/cloudlab/connectx4-mlx5/timing/` repeats `lan-rtt-ranking.yaml` and `lan-rtt-idle-states.yaml` on an `xl170` victim (ConnectX-4 Lx, Intel Xeon E5-2640 v4), where the shift and its reversal were first seen. Select `xl170` for both nodes. The idle-state study there disables the Xeon's `C3` and `C6`.

`configs/cloudlab/intel-e810/timing/` and `configs/cloudlab/broadcom-bcm57414/timing/` repeat `lan-rtt-ranking.yaml` on an E810-XXV and a BCM57414 victim with the NIC's own RSS transform. The attacker stays a `c6525-25g`, because its receive timestamps are part of the measurement.

## Victim conditions

- `timing.disabled_idle_states` disables the named cpuidle states (`/sys/devices/system/cpu/cpu0/cpuidle/state*/name`) on the receive CPUs for one run. The manifest records the usage of every state as `idle_states`. A run that entered a disabled state fails.
- `timing.attach_limiter: false` runs without an XDP program. The NIC's per-queue counters then verify the placement and may include up to 64 unrelated frames such as ARP. mlx5 can set up its receive rings differently without a program, so this removes the limiter and the XDP receive mode together.
- `timing.background_pps` starts a second sender on the attacker. It sends from `timing.background_sources` sources (default 1024) in `10.200.0.0/16` to the closed burst port for `timing.background_seconds` (default 10), which must outlast the run. The blackhole routes must cover that network. The load shares the attacker's NIC with the probes.

## Ranking and replay

The ranking configs run the whole attack in one session. A replay entry names the timing entry it learns from in `replay.ranking_from` and must use its probe source port, because the probe flow is the target. Its matrix over `replay.random_seed` and `replay.selection` alternates ranked and random replays. Before it changes either node, the controller ranks that entry's passed runs with `attacker/trafficgen/rank_timing_candidates.py`, which sees no queue labels. `replay.selection: ranked` takes the top `selected_count` candidates. `replay.direction` (default `slower`) sets which side ranks first. `auto` takes the side where the expected same-queue minority, one candidate in `network.queue_count`, lies. The Intel and Broadcom configs use it, because a deep idle state can make same-queue probes faster. `random` draws as many from the same pool (`random_seed`) as a control. The attacker replays growing prefixes of the set (`prefix_sizes`) against a 1 pps, burst 1 limiter until one admits the blocked target in all `cycles` cycles. An admission before the target's next token needs an eviction, so the victim must confirm one target insertion per admitted cycle.

A replay entry sets `timing: null` to drop the timing defaults. `verification.expect: either` keeps the run valid when the set resets nothing. The blackhole routes must also cover the flush pool `replay.flush_network` (default `10.192.0.0/11`). `replay-verification.json` holds the outcome, the smallest prefix that reset the target and the precision of the set. To see how precision grows with the repeats, rank subsets of a pool's runs offline with `rank_timing_candidates.py`: one `--holdout` per `timing.json`, `--rtt-source kernel --aggregate mean`.

## WAN emulation

`network.netem` adds delay per point. `attacker` and `victim` delay that node's egress. `attacker_ingress` delays everything the attacker receives through an IFB device. The WAN configs leave the victim alone, because netem on its egress replaces the `mq` root qdisc of the NIC under test. `limit_packets` (default 100000) replaces netem's 1000-packet queue, which drops longer bursts. Timing timeouts must exceed the delays plus four jitter widths.

The configs put jitter on `attacker_ingress` only. netem delays every packet independently, so jitter on the forward path would reorder the probe within its burst, while real paths delay back-to-back packets mostly alike.

## Cleanup

When a run ends, fails or is interrupted, the controller stops the attacker's senders before it restores the idle states and qdiscs and removes the blackhole routes. If it cannot confirm the senders stopped, the routes stay and the session stops, even with `continue_on_failure: true`.
