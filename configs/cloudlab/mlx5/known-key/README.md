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

