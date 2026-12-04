# RSS-steered XDP eviction lab

This CloudLab deployment provides two bare-metal nodes for investigating whether deterministic RSS steering can concentrate eBPF LRU eviction pressure and reset an XDP rate limiter's state.

| Node | Experiment address | Role |
|---|---|---|
| `victim` | `10.77.0.1/24` | XDP GCRA rate limiter and evidence capture |
| `attacker` | `10.77.0.2/24` | RSS-aware raw traffic generator |

The nodes share an isolated experiment link. CloudLab supplies separate control interfaces for SSH and file transfer; spoofed traffic must never be sent through the control network.

## Profile and setup

Import `profile.py` as a CloudLab profile. It defaults to Ubuntu 24.04 with a Utah `d6515` Broadcom BCM57414 victim and `c6525-25g` Mellanox ConnectX-5 sender. Profile parameters also expose `c6620`, observed with an Intel E810-C at 100 GbE, and `xl170` with Mellanox ConnectX-4.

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

Both programs provide `--help` and Python regression tests.

## Automated trials

Install the controller's YAML dependency on a machine with management SSH access to both nodes:

```sh
python3 -m pip install -r scripts/requirements.txt
```

Validate and inspect the expanded experiments without connecting to CloudLab:

```sh
python3 scripts/run_trial.py \
    --victim user@victim-control-host \
    --attacker user@attacker-control-host \
    --config configs/cloudlab-mlx5-smoke.yaml \
    --plan
```

Remove `--plan` to verify the remote revisions and artifact hashes, prepare the NIC, run every experiment defined by the YAML file, capture evidence and verify each result locally from the frozen evidence. The controller does not update the remote checkouts. `scripts/run_trial.py` handles orchestration; the commands executed for each remote phase are kept in the named helpers under `scripts/remote/`. Configurations with `network.expected_nic` validate the receiver's driver, model and link speed before changing NIC settings. The controller derives blackhole routes from the generated source-key range automatically unless the value is explicitly configured. Local-LRU modes specify `limiter.entries_per_lru`. The controller multiplies it by the victim's possible CPU count and records the requested, derived, actual and effective active capacities. Common-LRU and hash modes specify `limiter.max_entries` directly. Start with `configs/cloudlab-mlx5-smoke.yaml` to validate the setup. `configs/cloudlab-mlx5-sweep.yaml` runs the full sweep over map modes, capacities and chaff strategies with repetitions. Each trial is archived under `results/<experiment-name>-<trial-id>/` on the controller with its summary, evidence, verification report, manifest, RSS configuration, diagnostics and logs. Successful trials remove their remote temporary files after archiving. Failed trials retain them for diagnosis. Sweep names use a compact format such as `local-lru-sweep_mode-shared-local_lru-entries-16_chaff-steered_r01-<trial-id>`.

The `configs/` directory also contains Intel E810-C and Broadcom BCM57414 smoke and sweep plans.

## Trial preparation

Before collecting results:

1. Configure the intended RX queue count and RSS indirection table, then record `ethtool -i`, `-l`, `-x` and the UDP/IPv4 hash fields.
2. Stop `irqbalance`, pin each tested RX queue IRQ to a known CPU and disable RPS on those queues.
   IRQs are normally matched by a queue-specific `name_pattern`. For drivers
   such as `bnxt_en` that expose identical truncated IRQ names, set
   `match_mode: ordinal` to map the matching MSI-X vectors in numeric order.
3. Prevent victim replies to the generated source ranges from following another route:

```sh
sudo ip route replace blackhole 10.100.0.0/16
sudo ip route replace blackhole 10.200.0.0/16
```

4. Attach a fresh limiter without replacing another XDP program, verify receive hashing, reapply RSS after the attachment and export the current key and indirection table.
5. Validate a small steered batch against `rl_queue_stats` before running an attack.
6. Keep generated traffic on the experiment link and transfer RSS configuration and evidence through the control network.

Linux 6.8 mlx5 uses symmetric OR-XOR RSS input transformation without exposing it through older `ethtool -x` output. Export it with `--input-transform symmetric-or-xor`; Intel and newer/reporting configurations should use the transformation reported by `ethtool`.

## CloudLab documentation

- [Creating profiles](https://docs.cloudlab.us/creating-profiles.html)
- [Reservations](https://docs.cloudlab.us/reservations.html)
- [Control network](https://docs.cloudlab.us/control-net.html)
- [Hardware](https://docs.cloudlab.us/hardware.html)
