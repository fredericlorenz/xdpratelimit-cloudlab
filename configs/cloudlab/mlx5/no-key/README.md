# CloudLab unknown-key admission studies

These studies are the admission-based unknown-key attack, with the [timing studies](../timing/README.md) as the timing-based one. They evict the target's limiter entry without the victim's RSS key, its indirection table or the limiter's settings. The attacker owns one UDP flow to an echo endpoint on the victim and learns everything else from whether that flow's packets come back. The configs expect a ConnectX-5 victim, so select `c6525-25g` for both nodes. Plan a config first, then run it from a controller with management SSH to both nodes:

```sh
python3 scripts/run_no_key_trial.py --victim cl-victim --attacker cl-sender \
  --config configs/cloudlab/mlx5/no-key/CONFIG.yaml --plan
```

Remove `--plan` to collect data. `scripts/run_trial.py` accepts the same configs and hands them to this runner. `nic-transfer.yaml` in `configs/cloudlab/intel-e810/no-key/` and `configs/cloudlab/broadcom-bcm57414/no-key/` repeats the attack on the E810-XXV and the BCM57414, like the known-key `nic-boundary.yaml`. For Intel, request a 25 Gb/s experiment link.

## What the attacker knows

The attacker knows its own flow (`limiter.target_source`, `oracle.source_port` and the victim's `oracle.destination_port`), the victim's address and two spoofable source networks: `oracle.candidate_network` for candidates and `oracle.flush_network` for flushes. It does not know the RSS key or table, the queue count, the target's queue, the map mode, the key mode, the map size or the rate and burst. The controller exports the victim's RSS configuration to `rss.conf` in the result directory but never sends it to the attacker (`--plan` shows `rss_config_sent_to_attacker: false`). `rss.key: seeded` replaces the key the NIC drew at boot with one derived from `workflow.seed`, so every seed meets its own key and target queue.

## The admission oracle

Every measurement is one oracle trial. The attacker flushes the LRU with fresh sources from the flush network, sends one probe more than the target's burst back to back, checks that all but one reply, sends the chaff under test and probes once more before the deadline. A reply before the target's next token means the chaff evicted the target's entry, which the limiter then recreated with a full bucket. Without eviction the probe is dropped. The blackhole routes on the victim must cover both spoofed networks, so the victim drops its replies to spoofed sources instead of sending them out through its default route.

## Stages

Every workflow starts with `profile`:
- It times the round trip with three probes after quiet periods and counts a missing reply as a drop after twice the longest one.
- It counts the replies to `profile.max_burst` + 1 back-to-back probes as the burst and times the next admitted probe from their first send as the recovery per token, over `profile.rounds` rounds. Between rounds it waits until the measured burst has refilled, at most `profile.max_quiet_ms` (30 s by default). The deadline is 60% of the shortest recovery and a control without chaff must stay blocked at the deadline.
- It doubles a batch of fresh candidates from `profile.initial_keys` up to `profile.max_keys` until one batch evicts the target and keeps evicting it in `profile.validation_cycles` back-to-back cycles. This working set feeds the later stages. The flush grows to twice the batch.

| Mode | Studies | Question | Stages after `profile` |
|---|---|---|---|
| `direct` | `rate-ceiling.yaml`, `map-organization.yaml` | Does the discovered working set evict the target again? | `direct` |
| `rank` | `end-to-end.yaml`, `wan.yaml`, `burst-payoff.yaml`, `capacity-scaling.yaml`, `map-organization.yaml` | Which few candidates of the working set share the target's queue and do they keep evicting it without flushes? | `rank`, `rank-replay` |
| `rank-generalization` | `generalization.yaml` | Does the ranked set predict fresh sources on the target's queue? | `rank`, `rank-generalization` |
| `class-model` | `generalization.yaml`, `capacity-scaling.yaml`, `queue-count.yaml` | Can admission outcomes alone learn the RSS classes and do the learned classes evict this and other target flows? | `class-model`, `class-model-replay`, `class-minimal`, `class-transfer` |
| `blind` | `blind-baseline.yaml`, `queue-count.yaml`, `map-organization.yaml` | How often does a random set of a given size evict the target? This is the control for the ranked and learned sets. | `blind` |

`rank` group-tests random subsets of the working set. It first finds the subset size that evicts in about half the trials (`rank.calibration_sizes: auto`), then runs `rank.trials` subsets of that size. A candidate's score is the admission rate with it minus the rate without it. Growing prefixes of the ranking are tested until one evicts reliably (`rank.evaluation_sizes: auto`), redundant candidates are pruned one at a time, which `rank.prune: false` skips for large maps, and the selected set is tested in 30 holdout trials. Ten random sets of the same size are the control. `rank-replay` replays the selected set for `replay.cycles` cycles without flushes, after a normal flush and after a flush that sends one packet per source (`replay.start_states`), with 0 and 2 extra candidates (`replay.extra_keys`). A missed cycle leaves the target blocked, so the replay sends a normal flush instead of waiting for the target's burst to refill.

`rank-generalization` uses that the Toeplitz hash is XOR-linear. It fits which source-port change keeps a tuple in the ranked set's class when its address changes and predicts ports for fresh addresses from `generalization.seeds`. The same addresses with random ports are the control, each count in `generalization.counts` tested `generalization.repeats` times.

`class-model` ranks the working set in two stages and fits affine RSS classes to the evicting candidates: parity masks over the source address and port bits, with the number of class bits fixed by `class_model.bits` or learned from the data. Fresh holdout sources validate the model, which also identifies the target's class. The model never recovers the key or a queue number. `class-model-replay` replays fresh sources of the target's class, `class-minimal` finds the shortest such set and replays it like `rank-replay`. `class-transfer` fingerprints the class of the flows in `transfer.target_ports` with `transfer.screen_blocks` screens and replays the matching class for `transfer.cycles` cycles.

`blind` draws a fresh random set for every trial: `blind.trials` blocks, each with one set of every size in `blind.sizes` in shuffled order.

## Studies

Every study shares one operating point and varies one setting from it: a shared-local limiter with 16 entries per CPU, four queues pinned to CPUs 0–3, rate 1 packet/s and burst 10 like the known-key baseline, two packets per candidate and an RSS key derived from the seed (`rss.key: seeded`).

| Config | Question | Arms | Outcome | Runs |
|---|---|---|---|---|
| `end-to-end.yaml` | Can an attacker without the key evict the target end to end, how reliably and at what cost? | `rank` with 10 seeds, 1000 replay cycles per start state with 0 and 2 extra candidates | passed seeds, packets and time, selected size, its share on the target's queue and the replay admissions | 10 |
| `blind-baseline.yaml` | How much does learning save compared to random sources? | random sets of 16 to 128 sources, 100 per size and seed | admission per size next to the learned set size | 3 |
| `generalization.yaml` | Does the learned knowledge evict the target with sources never probed? | `rank-generalization` with 12 to 18 predicted sources against random ports, `class-model` with replay, minimal set and three transfer flows | predicted against control admissions per count, class bits, minimal size and transfer admissions | 10 |
| `capacity-scaling.yaml` | Does learning still work at realistic map sizes and which method scales? | `rank` and `class-model` at 16, 64, 256 and 1024 entries per CPU, with profile, flush, budget and replay extras scaled to the capacity | passed seeds, selected or minimal size against the capacity, share on the target's queue, packets and time | 24 |
| `queue-count.yaml` | How does the queue count change the advantage over random sources? | `class-model` and `blind` with 2, 4 and 8 queues, blind sizes 0.5 to 2 times queues × 16 | learned class bits and minimal size against the blind admission curve | 18 |
| `wan.yaml` | Does a WAN path cost precision or only time? | `rank` on the LAN and behind a 34 ms round trip with 424 µs jitter, replays with 0 to 4 extra candidates | share on the target's queue, replay admissions per extra count, time | 6 |
| `rate-ceiling.yaml` | Up to which limiter rate does the oracle work? | `direct` at 1 to 100 packets/s with burst 10 and burst 1 | the rate at which the profile or the replay starts to fail and whether it depends on the burst | 36 |
| `burst-payoff.yaml` | How much traffic gets past the limiter per eviction and how does it grow with the burst? | `rank` with burst 1, 10 and 100 at 1 packet/s, 1000 replay cycles from a flush with 0 and 2 extra candidates | admitted packets per second and chaff packets per admitted packet against the burst | 9 |
| `map-organization.yaml` | Does the attacker notice when steering brings nothing or eviction is impossible? | `rank` and `blind` on a 64-entry common LRU, `direct` on a 64-entry hash | ranked set about as large as a blind one with little preference for the target's queue, the hash's profile fails | 9 |
| `nic-transfer.yaml` | Does the attack carry over to another RSS implementation? | `rank` and `class-model` on the E810-XXV and the BCM57414 | passed seeds, set sizes, class bits and their agreement with the real queues | 6 per NIC |

## Limitations

- **Rate ceiling.** The probe must arrive before the target's next token. The profile sets the deadline to ⌊0.6 × R⌋ for the shortest recovery R and waits t = max(2 × longest round trip, min(10 ms, deadline / 8)) for each reply. It fails when the deadline is at most 2t plus the 5 ms settle time. With a 1 ms round trip the deadline needs 10 ms, so R must reach about 17 ms and the limiter rate can be at most about 60 packets/s. On CloudLab 50 packets/s passed and 75 packets/s failed with burst 10 and burst 1. The 10 ms and the 5 ms are the calibrator's `--probe-timeout-ms` and `--settle-ms` defaults, which the configs do not change. A longer round trip such as a WAN path lowers the ceiling.
- **Class model beyond 64 entries.** At 256 and 1024 entries per CPU the working set barely evicts the target and the group sizes with mixed outcomes span only about 12 to 15 candidates. The group-size calibration then finds no balanced size or the checkpoints and the packet budget run out before a model validates, even with 1000 first-stage training trials at 1024 entries. `rank` still selects an evicting set at every capacity, so it is the method that scales.
- **Number of class bits.** With learned bits the fit can stop at a correct but coarser model, which merges the target's queue with others. The studies therefore set `class_model.bits` to log2 of the queue count, which assumes the attacker knows that count. `rank` needs no such assumption.

## Arms, seeds and repetitions

A config with the sections above at the top level runs one trial. To run several, move them under `defaults` and list `experiments`, as in the known-key studies. Every experiment has a `name`, optional `overrides` that are merged into the defaults and an optional `matrix` that runs every combination of its dotted paths:

```yaml
defaults:
  limiter: {entries_per_lru: 16, ...}
  workflow: {mode: rank, seed: 707, ...}
experiments:
  - name: local
    matrix:
      limiter.entries_per_lru: [16, 64]
      workflow.seed: [707, 708, 709]
  - name: common
    overrides:
      limiter: {map_mode: shared-global, entries_per_lru: null, max_entries: 64}
```

A `null` override removes a default. The experiment name and every matrix value except the seed name the arm, such as `local_lru-entries-64`. `workflow.seed` picks the candidate pool and the random choices of every stage, so the seeds of one arm repeat it with independent candidates.

The runner moves on after a failed trial but stops when cleanup failed, a preflight check failed or the run was interrupted, because leftover routes, qdiscs or senders would affect the next trial. `session-*.json` in `results_directory` lists the planned arms and seeds and the status of every trial.

## Results

Each trial writes `no-key-ARM-seed-SEED-ID/` under `results_directory`, where a single-trial config uses its mode as the arm:

| File | Content |
|---|---|
| `manifest.json` | status, stage commands, times and exit codes, victim verification and the workflow outcome |
| `victim-verification.json` | whether the victim's counters confirm that the target entry was recreated (`reset-confirmed`) |
| `oracle-profile.json`, `working-set.json` | the measured oracle settings and the working set |
| `rank-result.json`, `rank-replay.json` | training trials, scores, the selected set, its controls and the replays |
| `rank-generalization.json` | predicted and control sets with their admissions |
| `class-model-result.json`, `rss-class-model.json`, `class-model-schedule.json`, `class-model-replay.json`, `class-minimal.json`, `class-transfer.json` | the class-model stages |
| `direct-replay.json`, `blind-sweep.json` | the direct replay and the blind sweep |
| `ground-truth.json` | the real queues of every learned set |
| `rss.conf`, `evidence.json`, `orchestrator.log`, `*.stdout.log`, `*.stderr.log` | victim exports, BPF evidence and logs |

A trial `passed` when every stage completed, the victim confirmed at least one reset and cleanup succeeded. Whether the attack worked is in the admissions. `ground-truth.json` is written after the trial from the victim's `rss.conf` with a port of the generator's Toeplitz hash. It reports the share of each learned set on the target's queue, how well each class model matches the real queues and, for blind sets, how often the target's queue received at least `limiter.entries_per_lru` sources. It only evaluates the attack and never changes the status.

`scripts/summarize_no_key_trials.py` pools the seeds of every arm found under the given directories: pass and reset counts, median packets, time, set size and target-queue share, plus summed admissions per replay, transfer and blind size. `--output` writes the full summary as JSON.

```sh
python3 scripts/summarize_no_key_trials.py results/raw/cloudlab/mlx5/no-key --output summary.json
```

## WAN emulation

`network.netem` adds delay as in the [timing studies](../timing/README.md#wan-emulation). The profile measures the longer round trip and raises its reply timeout, while the deadline still follows the recovery time. A delay close to the recovery time leaves no room for a probe, so `profile` then fails with `recovery window is too short for a reliable probe`.

## Cleanup

When a trial ends, fails or is interrupted, the controller stops the attacker's senders before it stops the echo endpoint, detaches the limiter, restores the qdiscs and removes the blackhole routes. If it cannot confirm that the senders stopped, the routes stay and the session stops. A passed trial also removes its remote trial directory.
