# CloudLab mlx5 mitigation studies

Run a plan first, then the selected config, from a controller with management SSH to both nodes:

```sh
python3 scripts/run_trial.py --victim cl-victim --attacker cl-sender \
  --config configs/cloudlab/mlx5/mitigations/CONFIG.yaml --plan
```

Remove `--plan` to collect data. The controller requires clean, matching remote commits; it builds, checks RSS and packet accounting, archives each fresh-map trial, and detaches XDP. A `passed` trial means its evidence is valid, not that the mitigation was effective. Compare `protected`, `retained`, and `reset` separately: retaining the LRU entry does not prove penalty protection.

## Sender validation

`sender-validation.yaml` compares validation off/on across 30 trials per arm. With validation on, unvalidated chaff must be rejected before state allocation. Focused configs have five repetitions each:

| Config | Question |
|---|---|
| `sender-validation-admission.yaml` | Can three reply-capable clients join and receive application replies? |
| `sender-validation-replay.yaml` | Which same-address, different-address, and expired cookie replays are accepted? |
| `sender-validation-budget.yaml` | Does the global challenge budget bound bursts? |
| `sender-validation-handshake.yaml` | What is the two-flight handshake RTT on this link? |
| `sender-validation-hot-path.yaml` | What is established-source kernel test-run cost with validation off/on? |

Replay does not prove a new address is reply-capable. RTT is link-specific; kernel test-run time is not NIC throughput.

## Penalty sketch

| Config | Question |
|---|---|
| `penalty-sketch-eviction.yaml` | Does sketch-on block a premature retry after LRU pressure, compared with sketch-off? |
| `penalty-sketch-validation.yaml` | Does adding the sketch change results when validation already rejects chaff? |
| `penalty-sketch-fresh-sources.yaml` | How does width affect first-packet drops for synthetic identities? |
| `penalty-sketch-layout.yaml` | How do one, two, or four rows behave with 4096 timestamp cells? |
| `penalty-sketch-hot-path.yaml` | How does established-source kernel test-run cost change with row count? |
| `penalty-sketch-contention.yaml` | How often do concurrent kernel test runs hit the first-row guard? |
| `penalty-sketch-live-contention-{1q,4q}.yaml` | Does real one- versus four-queue RSS produce guard-busy drops? |

Fresh-source trials use one packet per synthetic identity and burst one; report collision-related rate drops separately from guard-busy drops. The layout trial fixes timestamp-cell count, not total map memory. Kernel test-run studies do not send NIC traffic. Live contention trials record sender, NIC, XDP, RSS, CPU and seed evidence; invalid queue spread or packet accounting invalidates a trial. `scripts/summarize_live_contention.py` pairs sketch-off/on results. None of these are a table-versus-sketch contention test.

## Table, sketch, and memory-matched eviction

`protpen-table-eviction.yaml` contains same-LRU-capacity controls and `matched-memory-*` arms for table, sketch, larger LRU and non-evicting hash, with validation off/on. Use the matched-memory arms for the headline comparison. Their map-charge budgets were measured on the 32-possible-CPU CloudLab victim and are checked within 5%; recalibrate after a host or kernel change. Each arm has ten fresh-map trials. Report `reset`, `retained`, `protected`, table guard/full/error outcomes, and hash insertion failures separately.

`protpen-table-equal-memory.yaml` checks separately captured map charges. Capture each attached program with `python3 scripts/protpen_table_equal_memory.py capture PROGRAM_ID --output REPORT.json`, then use its `compare` command with that config.

## Live workloads and client service

Attach a fresh source-key `shared-local` limiter at 10 packets/s, burst 10. `protpen-table-live-limiter.yaml` names table16/64/256, comparable sketch64/256/1024, LRU, and client conditions. The live runner checks the actual attachment and archives memory and XDP counters:

```sh
python3 scripts/run_protpen_table_live_workload.py \
  configs/cloudlab/mlx5/mitigations/protpen-table-hot-live-8.yaml \
  --limiter-config configs/cloudlab/mlx5/mitigations/protpen-table-live-limiter.yaml \
  --condition table16 --victim cl-victim --sender cl-sender --output table.json
```

Run the same workload on a fresh `sketch64` attachment, saving `sketch.json`; then check the pair with `python3 scripts/compare_protpen_hot_live.py table.json sketch.json --output pair.json`. Alternate order across repetitions. This verifies matched offered load, queue distribution and memory, and gives a hot-source XDP ingress floor, not maximum XDP throughput. The cold paced/burst workloads test distinct-source guard behavior; the penalty workload tests table placement failures. Blackhole `10.100.0.0/16` on the victim during distinct-source workloads to suppress replies, then remove the route.

For client service, `protpen-table-clients.yaml` defines four sources: 5 packets/s, 10 packets/s, bursts of five, and bursts of 20. Run each of `clients-lru`, `clients-table`, `clients-sketch` and their `-validation` variants on fresh maps:

```sh
python3 scripts/run_protpen_client_study.py --condition clients-table \
  --output-dir results/raw/cloudlab/mlx5/mitigations/protpen-clients/clients-table-r1
```

The runner checks that both nodes run the same clean commit and that their copies of the study's scripts and configs match the local ones, attaches the selected limiter, runs the clients for 30 seconds, and sends the existing paced 20,000-source workload around second 10. It saves one-second client service, actual pressure timing, XDP packet accounting, measured map memory, and the node commit, then cleans up XDP, aliases, and the reply blackhole route. Use several repetitions with varied arm order. Table16 and sketch64 have nearly equal map charge; the LRU arm uses less memory. This study measures service during new-source pressure; use the separate matched-memory eviction trials to establish penalty protection.
