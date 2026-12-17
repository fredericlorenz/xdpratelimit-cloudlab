# CloudLab known-key eviction studies

The standard YAMLs are self-contained trial matrices. Use a ConnectX-5 victim and sender
(`c6525-25g`); the NIC-specific `nic-boundary.yaml` variants also cover Broadcom and Intel
E810-XXV. For Intel, request a 25 Gb/s experiment link.

Plan a matrix:

```sh
python3 scripts/run_trial.py --victim cl-victim --attacker cl-sender \
  --config configs/cloudlab/mlx5/known-key/CONFIG.yaml --plan
```

Remove `--plan` to run it. Each trial attaches a fresh limiter, exports the victim RSS key/table,
blackholes generated chaff networks, sends the attack, captures BPF evidence, verifies the result,
and archives the reports under the configured `results_directory`.

The shared baseline is a source-key `shared-local` limiter with 64 entries per active CPU, four
queues pinned to CPUs 0–3, rate 1 packet/s, burst 10, 96 steered chaff keys, and two packets per
key. `chaff_seed` changes generated ports; `steered` chaff is restricted to the target RX queue.

`verification.json` reports `outcome`, `resets`, `premature_admissions`, `admissions`,
`retained_admissions`, `excess_admissions`, `excess_pps`, `victim_margin_ns`,
`chaff_packets_by_queue`, and `state_insert_failures`. `attack.json` records phase counts,
timestamps, target queue/port, and the deadline. `expect: either` validates evidence without
requiring a particular reset outcome.

## Studies

| Config | Question | Arms | Outcome | Runs |
|---|---|---|---|---|
| `premature-admission.yaml` | Does eviction let the throttled target pass early and does it stay throttled without eviction? | 96 steered keys, which overflow the 64-entry LRU, against 32 that fit, each with 20 retries. A throttle check sends 30 target packets before chaff that fits | 96 keys `reset` with `premature_admissions`. 32 keys and the throttle check stay `retained` with every retry dropped | 25 |
| `admission-depth.yaml` | How many retries pass that the original allowance would have dropped? | a burst of 10 against 50, with 10 retries beyond each burst | `premature_admissions` equal to the burst | 10 |
| `capacity-boundary.yaml` | Is the reset boundary sharp and repeatable? | 56 to 72 steered keys with every count from 62 to 66, ten seeds each | reset share per key count and the width of the mixed range, expected near 64 keys | 90 |
| `steering-advantage.yaml` | How much cheaper is steered chaff than random chaff at the same offered load? | steered and random chaff at 32 to 512 keys | smallest key count that resets in half the seeds, about 4 times higher for random chaff with 4 queues | 144 |
| `traffic-shape.yaml` | Does eviction depend on how chaff packets arrive and not only on how many keys send them? | 128 steered keys with 1 to 4 packets per key, back-to-back or round-robin order and unpaced or paced at 1,000 to 100,000 packets/s | reset share per arm. One packet per key has kept the target so far | 50 |
| `map-organization.yaml` | How do the six map layouts compare at equal entries and what does each cost in memory? | the six layouts with 2048 entries each against 48, 64, 96, 1984, 2048, 2112 and 4096 steered keys | reset share per layout and key count next to `capacity.total_bytes_memlock`. The hashes stay `retained` with insertion failures | 126 |
| `common-lru-steering.yaml` | Does steering also lower the cost of evicting from a common LRU? | steered and random chaff on `shared-global` with 2048 entries at 1920, 2016, 2048, 2080, 2176, 2560, 3072 and 4096 keys | reset share per chaff type and key count | 80 |
| `queue-count.yaml` | Does the random-chaff boundary grow with the queue count while the steered one stays put? | 1 to 32 queues, each with random chaff at 0.5 to 2 times 64 keys per queue and 96 steered keys | random boundary near 64 keys per queue, steered chaff resets at every count. With one queue both agree | 125 |
| `nic-boundary.yaml` | Does the steered boundary generalize across NICs? | 48 to 80 steered keys on the ConnectX-5, BCM57414 and E810-XXV at 25 Gb/s | reset share per key count and NIC. Each NIC comes with its own host type, so a difference may come from the host | 25 per NIC |
| `non-evicting-cost.yaml` | What does the non-evicting hash give up when it fills? | `hash-shared`, `shared-global` and `shared-local` with 2048 entries each under 4096 random keys | the hash stays `retained` with `state_insert_failures`, two per refused source. The LRUs reset without failures | 15 |
| `rate-ceiling.yaml` | Up to which configured rate can eviction still admit the target early? | limiter rates from 1 to 16,000 packets/s with 96 steered keys and 20 retries | `premature_admissions` fall from about 9 near 900 packets/s to 0 near 9,000. `victim_margin_ns` turns negative near 900 | 50 |
| `capacity-scaling.yaml` | Does the boundary hold at realistic map sizes and how long does the attack take? | 64 to 65536 entries per LRU, each with steered chaff at 0.9 and 1.1 times its entries | `retained` below and `reset` above each capacity next to `eviction_window_ns` | 40 |
| `irq-placement.yaml` | Does the attack still work when irqbalance places the receive IRQs? | pinned queues against irqbalance, each with 96 steered or 256/384 random keys | reset share per arm next to the recorded queue and CPU pairs | 60 |
| `target-queue.yaml` | Does the target's RX queue change the cost of evicting it? | the target on each of the 4 queues with 62/64/66 steered or 256 random keys | reset share per queue and chaff type next to the chaff on the target's queue | 80 |
| `prefilled-lru.yaml` | Do entries that already fill the target's LRU change the chaff that evicts it? | an empty map or 64 prefill sources on the target's queue with 1 or 2 packets each, under 56/62/63/64/65/66/72 steered keys | reset share per key count and prefill | 105 |
| `active-target.yaml` | Does a target that keeps sending during the chaff resist eviction? | 0/1/4/16 target packets, with 32–128, 64–256, 160–640 and 544–2176 steered keys respectively | reset share next to `resets`, which include reinsertions during the chaff | 100 |
| `sustained-bypass.yaml` | Can repeated eviction keep the target above its configured rate? | 20 cycles at 10 packets/s with 96 fresh steered keys and 10 retries each, gaps from 0 ms to 2 s. A control sends one key per cycle | `excess_admissions` of about 9 per cycle at 100 ms, none from 1 s and the highest `excess_pps` at 0 ms. The control has none | 50 |
| `client-service-attack.yaml` | Do legitimate clients keep their service during a sustained known-key attack? | 100 cycles at 100 ms gaps on the `clients-lru`, `clients-table` and `clients-sketch` arms | each client's `service_fraction` before, during and after the attack, split by whether it shares the target's queue | 1 per run of the runner |

## Standard matrices

| Config | Matrix/arms | Runs |
|---|---|---:|
| `premature-admission.yaml` | 32/96 keys, plus a 30-packet throttle control | 25 |
| `admission-depth.yaml` | burst 10/50, 5 seeds each | 10 |
| `capacity-boundary.yaml` | keys 56–72 around 64, 10 seeds | 90 |
| `steering-advantage.yaml` | steered/random boundary arms, 10 seeds | 144 |
| `traffic-shape.yaml` | 1–4 packets/key, order, and 0–100k pps pacing | 50 |
| `map-organization.yaml` | six map modes × keys 48–96, 1984–2112 and 4096 × 3 seeds | 126 |
| `common-lru-steering.yaml` | shared-global, keys 1920–4096 around 2048, steered/random | 80 |
| `queue-count.yaml` | 1/4/8/16/32 queues, random and steered | 125 |
| `nic-boundary.yaml` | keys 48/56/64/72/80, 5 seeds per NIC | 25 per NIC |
| `non-evicting-cost.yaml` | hash-shared/shared-global/shared-local, 4096 keys | 15 |
| `rate-ceiling.yaml` | limiter rates 1–16000 pps, 5 seeds | 50 |
| `capacity-scaling.yaml` | 64–65536 entries/LRU at 0.9×/1.1× capacity | 40 |
| `irq-placement.yaml` | pinned vs irqbalance, 96 steered or 256/384 random keys | 60 |
| `target-queue.yaml` | target queues 0–3, 62/64/66 steered or 256 random keys | 80 |
| `prefilled-lru.yaml` | empty or 64 unreferenced/referenced prefill sources, keys 56–72 | 105 |
| `active-target.yaml` | 0/1/4/16 target packets, 32–128 chaff keys after each | 100 |
| `sustained-bypass.yaml` | 20 cycles with 0–2000 ms gaps plus control | 50 |

## Client service

`client-service-attack.yaml` is consumed by the separate client-study runner, not `run_trial.py`:

```sh
python3 scripts/run_protpen_client_study.py --condition clients-lru --workload known-key \
  --output-dir results/raw/cloudlab/mlx5/known-key/client-service/clients-lru-r01
```

It runs 100 attack cycles at 100 ms gaps and reports each client’s service before, during, and
after the attack. Use `clients-table` and `clients-sketch` for the other mitigation arms.

The studies currently require source keys; five-tuple/flow-key verification is not implemented.

