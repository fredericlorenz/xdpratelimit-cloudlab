# RSS-steered XDP eviction lab

This CloudLab deployment provides two bare-metal nodes for investigating whether deterministic RSS steering can concentrate eBPF LRU eviction pressure and reset an XDP rate limiter's state.

| Node | Experiment address | Role |
|---|---|---|
| `victim` | `10.77.0.1/24` | XDP GCRA rate limiter and evidence capture |
| `attacker` | `10.77.0.2/24` | RSS-aware raw traffic generator |

The nodes share an isolated experiment link. CloudLab supplies separate control interfaces for SSH and file transfer; spoofed traffic must never be sent through the control network.

## Profile and setup

Import `profile.py` as a CloudLab profile. It always allocates two nodes with fixed experiment addresses: `victim` at `10.77.0.1/24` and `attacker` at `10.77.0.2/24`. The default hardware pairing is a `d6515` Broadcom BCM57414 victim and a `c6525-25g` Mellanox ConnectX-5 sender. Profile parameters also expose `c6620`, observed with an Intel E810-C at 100 GbE and `xl170` with Mellanox ConnectX-4. Dedicated plans currently cover Broadcom BCM57414, Intel E810-C and Mellanox ConnectX-5 receivers. Use them without changing their experiment IPs.

At startup, `cloudlab/setup.sh` installs dependencies, builds both components and records system and NIC diagnostics. Check provisioning with:

```sh
cat /local/cloudlab-setup.status
cat /local/cloudlab-setup.log
cat /local/cloudlab-node-diagnostics.txt
```

`ready` confirms setup only. It does not validate RSS steering.

Identify the experiment interface on either node with:

```sh
export IFACE=$(ip -o -4 addr show | awk '$4 ~ /^10\.77\.0\./ {print $2; exit}')
```

## Components

- `victim/ratelimit`: native-XDP GCRA limiter with shared or per-CPU values, common or per-CPU LRU policies, non-evicting controls and persistent target auditing.
- `attacker/trafficgen`: raw IPv4 generator with ordinary and symmetric OR-XOR Toeplitz prediction, queue-targeted tuple search, matched random controls and JSON trial summaries.

Both programs provide `--help` and Python regression tests. Their component READMEs contain build and trial commands.

## Automated trials

Install the controller's YAML dependency on a machine with management SSH access to both nodes:

```sh
python3 -m pip install -r requirements.txt
```

Validate and inspect the expanded experiments without connecting to CloudLab:

```sh
python3 scripts/run_trial.py \
    --victim user@victim-control-host \
    --attacker user@attacker-control-host \
    --config configs/cloudlab/mlx5/baseline/smoke.yaml \
    --plan
```

Remove `--plan` to execute the expanded experiments. The controller checks the revisions and artifact hashes of the existing remote checkouts during preflight. It does not update them. Verification runs locally from the frozen evidence. `scripts/run_trial.py` handles orchestration, while named helpers under `scripts/remote/` define each remote phase. Configurations with `network.expected_nic` validate the receiver's driver, model and link speed before changing NIC settings. The controller derives blackhole routes from the generated source-key range unless they are configured explicitly.

Local-LRU modes specify `limiter.entries_per_lru`. The controller multiplies this value by the victim's possible CPU count and records the requested, derived, actual and effective active capacities. Common-LRU and hash modes specify `limiter.max_entries` directly. Start with `configs/cloudlab/mlx5/baseline/smoke.yaml` to validate the setup. `configs/cloudlab/mlx5/baseline/sweep.yaml` defines the full sweep over map modes, capacities and chaff strategies with repetitions. The sweep continues after a failed trial and reports an overall failure at the end.

`configs/cloudlab/mlx5/mitigations/sender-validation.yaml` runs a matched pair with `limiter.validate_senders` off and on. Both trials run the same UDP echo endpoint (`traffic.echo_endpoint: true`); only the enabled trial gives it an admission map and validates the attacker's real source. Spoofed chaff sources cannot allocate limiter state unless they complete their own return-path proof. `limiter.validation_pps` and `limiter.validation_burst` cap the total request and response packets XDP will pass to that endpoint; `limiter.validation_lifetime_seconds` sets how long a challenge remains valid.

Focused configs in the same directory cover low-rate admission, cookie replay, the XDP admission budget, legitimate handshake latency and established-source processing. They use `scripts/run_trial.py`; see the mitigation README for expected evidence. Every run starts with fresh maps, and replay records remain separate from independently admitted addresses.

Additional ConnectX-5 characterization plans are grouped by topology, capacity, map organization, steering and sensitivity under `configs/cloudlab/mlx5/characterization/`. The queue-count plan keeps `shared-local` and 64 entries per CPU LRU fixed while testing 1, 4 and 8 queues with matching CPU affinities. The capacity plan brackets a workload of one target plus 255 chaff identities with 64 through 512 entries per LRU. The map controls compare shared local LRU, shared common LRU and a non-evicting shared hash at an effective active capacity of 256 entries: 64 entries in each of four active local partitions versus 256 total entries for common-LRU and hash maps. Every condition has three repetitions. The RSS check keeps the NIC's known `symmetric-or-xor` transform for export, then deliberately gives the sender a `none` prediction in the negative control; the verifier reports whether chaff was actually missteered away from the target queue. Run it only when the configured NIC transform matches the hardware.

Trials are archived beneath the configured `controller.results_directory`. A completed trial includes the summary, evidence, verification report, manifest, RSS configuration, diagnostics and logs. Successful trials remove their remote temporary files after archiving. Failed trials retain them for diagnosis and their manifests record the error. Sweep names use a compact format such as `shared-local-capacity-reset_lru-entries-64_r01-<trial-id>`.

## Trial preparation

Before collecting results:

1. Configure the intended RX queue count and RSS indirection table, then record `ethtool -i`, `-l`, `-x` and the UDP/IPv4 hash fields.
2. Stop `irqbalance`, pin each tested RX queue IRQ to a known CPU and disable RPS on those queues. IRQs are normally matched using a queue-specific `name_pattern`. Drivers such as `bnxt_en` can expose identical truncated IRQ names. Use `match_mode: ordinal` to map their matching MSI-X vectors in numeric order.
3. Prevent victim replies to the generated source ranges from following another route:

```sh
sudo ip route replace blackhole 10.100.0.0/16
sudo ip route replace blackhole 10.200.0.0/16
```

4. Attach a fresh limiter without replacing another XDP program, verify receive hashing, reapply RSS after attachment and export the current key and indirection table.
5. Validate a small steered batch against `rl_queue_stats` before running an attack.
6. Keep generated traffic on the experiment link and transfer RSS configuration and evidence through the control network.

Linux 6.8 mlx5 uses symmetric OR-XOR RSS input transformation without exposing it through older `ethtool -x` output. Export it with `--input-transform symmetric-or-xor`; Intel and newer/reporting configurations should use the transformation reported by `ethtool`.

## CloudLab documentation

- [Creating profiles](https://docs.cloudlab.us/creating-profiles.html)
- [Reservations](https://docs.cloudlab.us/reservations.html)
- [Control network](https://docs.cloudlab.us/control-net.html)
- [Hardware](https://docs.cloudlab.us/hardware.html)
