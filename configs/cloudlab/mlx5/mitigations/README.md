# CloudLab mlx5 mitigation experiments

The matched-trial controller requires both hosts at the same clean commit. It builds, attaches a fresh limiter, checks RSS and packet accounting, archives each trial, then detaches.

## Sender validation

Run `sender-validation.yaml` with `python3 scripts/run_trial.py --victim cl-victim --attacker cl-sender --config CONFIG`. It keeps both resets and retained state across 30 fresh-map trials per condition. With validation on, the verifier requires all 512 chaff packets rejected before allocation, one consumed permit and state insertion, and complete target/queue evidence.

Focused configs use the same controller and five fresh-map repetitions each. Lab-owned `10.77.0.2`, `.3`, and `.4` receive replies; replayed cookies do not count as independently reply-capable addresses.

| Config | Required observation |
|---|---|
| `sender-validation-admission.yaml` | Three handshakes and application replies; six control passes, three permits consumed and state insertions, three ordinary packets. |
| `sender-validation-replay.yaml` | Same-address replay acknowledged before expiry; different-address and expired replays rejected. Two independent admissions; seven control passes, two permits and insertions. |
| `sender-validation-budget.yaml` | Eight paced requests pass; a 16-request burst admits four and drops 12, without state allocation. |
| `sender-validation-handshake.yaml` | Thirty two-flight handshakes and paired replies; 60 control passes, one permit and insertion. The archive separates first admission from 29 later exchanges. |
| `sender-validation-hot-path.yaml` | Twenty paired kernel-duration samples with validation off/on, each repeating 100,000 packets. |

Handshake RTT describes this isolated link. `BPF_PROG_TEST_RUN` duration describes the established-source XDP path on the tested kernel/CPU; neither measures Internet latency, NIC throughput, endpoint CPU, or new-sender XDP cost.

## Protected penalty table

[Matched RSS trial](protpen-table-eviction.yaml): 80 trials at the same ordinary LRU capacity, plus 60 trials comparing the table, a larger LRU, and a non-evicting hash at matched map memory. Each condition has ten fresh-map repetitions.

```sh
python3 scripts/run_trial.py --victim cl-victim --attacker cl-sender \
  --config configs/cloudlab/mlx5/mitigations/protpen-table-eviction.yaml
```

Use the `matched-memory-*` arms for the headline comparison. Their budgets were calibrated on the 32-possible-CPU CloudLab victim, separately for validation off/on. The runner archives total map `bytes_memlock` and rejects charges outside the 5% band below the configured budget. Recalibrate on a different host if needed.

Report `reset`, `retained`, `protected`, `guard_busy`, and `internal_error` separately, along with state insertion failures for the hash. Protection begins only at a rate drop. Run `sudo make -C victim/ratelimit check` for kernel correctness.

For other live workloads, attach a **fresh** source-key, shared-local limiter at 10 packets/s and burst 10; build `attacker/trafficgen/trafficgen` on the sender. [Live limiter conditions](protpen-table-live-limiter.yaml) specify LRU, 16/64/256-bucket tables, and client variants. The runner rejects mismatched attachment settings, client IPs, or map size. Example:

```sh
python3 scripts/run_protpen_table_live_workload.py \
  configs/cloudlab/mlx5/mitigations/protpen-table-cold-live-paced.yaml \
  --limiter-config configs/cloudlab/mlx5/mitigations/protpen-table-live-limiter.yaml \
  --condition table16 --victim cl-victim --sender cl-sender --output /tmp/cold-live.json
```

| Workload YAML | Question and traffic |
|---|---|
| `protpen-table-cold-live-paced.yaml`, `-burst.yaml` | Guard-busy drops: 20,000 distinct, unselected source IPs, one packet each, at 10,000 packets/s or sender maximum. Compare `guard_busy_drop / cold_miss_attempts` across bucket counts and LRU. |
| `protpen-table-penalty-live.yaml` | Placement failures: 64 sources × 11 packets against a nominal 16 × 4-slot table; inspect `promotion_full`. |
| `protpen-table-hot-live.yaml`, `-8.yaml`, `-16.yaml` | Protected-source cost with 4/8/16 sender processes and 200,000 packets total; check offered versus XDP ingress rate and RX-queue spread. |

For distinct-source workloads, temporarily blackhole `10.100.0.0/16` on the victim to suppress ICMP replies, then remove the route. Repeat with fresh maps and recorded hash keys. Sources follow a controlled lab sequence, not Internet client traffic. If every offered packet reaches XDP, throughput is only a lower bound on capacity.

The [passive NIC sampler](protpen-table-live-nic.yaml) records attached settings, map memory, per-queue and XDP counters over 60 seconds. Start it before traffic; its rate includes idle time. Use the same `--limiter-config` and `--condition` arguments.

### Controlled client service

[Client mix](protpen-table-clients.yaml): `10.77.0.3` sends 5 packets/s, `.4` sends 10 packets/s, `.5` sends bursts of five once per second, and `.6` bursts of 20 once per second. The attack target is `.2`. Add sender aliases with `bash scripts/remote/sender_aliases.sh add 10.77.0.2 10.77.0.3 10.77.0.4 10.77.0.5 10.77.0.6`; remove them afterward with `remove`. Attach a fresh limiter with `--client-source` for `.3`–`.6` and the matching `clients-*` condition. Run the validation echo endpoint and use `send --validate` when validation is on.

Start the receiver and passive NIC sampler on the victim; wait for the ready file. Run the sender and bounded RSS trial traffic during the 30-second window with one trial ID. Transfer sender reports over management SSH, then compare:

```sh
python3 scripts/protpen_table_clients.py receive configs/cloudlab/mlx5/mitigations/protpen-table-clients.yaml --trial-id "$TRIAL_ID" --ready-file /tmp/protpen-clients.ready --output /tmp/protpen-received.json
python3 scripts/protpen_table_clients.py send configs/cloudlab/mlx5/mitigations/protpen-table-clients.yaml --trial-id "$TRIAL_ID" --output /tmp/protpen-sent.json
python3 scripts/protpen_table_clients.py compare configs/cloudlab/mlx5/mitigations/protpen-table-clients.yaml --sent /tmp/protpen-sent.json --received /tmp/protpen-received.json --xdp-report /tmp/protpen-nic.json --attack-summary /tmp/protpen-attack.json --output /tmp/protpen-service.json
```

Repeat LRU/table × validation off/on with fresh maps and matched memory. The strict matched-RSS verifier rejects concurrent client packets; use the separate matched trial to prove steering and eviction. Report XDP drops, post-XDP loss, and received service per client.

### Equal memory

[Equal-memory config](protpen-table-equal-memory.yaml) lists LRU, table, sketch, and non-evicting-hash reports. Capture each attached program with `python3 scripts/protpen_table_equal_memory.py capture PROGRAM_ID --output REPORT.json`, then run `compare` with that YAML. It sums kernel `bytes_memlock`, reports active-CPU LRU capacity, and rejects differences over 5%; it does not select capacities or create missing reports.
