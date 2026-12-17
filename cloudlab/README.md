# CloudLab RSS/XDP lab runbook

`profile.py` provisions two bare-metal nodes on an isolated experiment link: victim `10.77.0.1/24` runs the XDP limiter; sender `10.77.0.2/24` runs traffic workloads. Management SSH and file transfer use separate control interfaces. The profile supports Broadcom BCM57414, Intel E810-XXV and E810-C and Mellanox ConnectX-4/5 receivers; choose configs for the actual victim NIC. A `c6620` has a 25 Gb/s E810-XXV and a 100 Gb/s E810-C experiment port. Its 25 Gb/s port needs the profile's experiment link speed set to 25 Gb/s, otherwise CloudLab chooses the port.

## Before a trial

`cloudlab/setup.sh` installs dependencies and builds both components. On each node, confirm `ready` and inspect `/local/cloudlab-setup.log` and `/local/cloudlab-node-diagnostics.txt`:

```sh
cat /local/cloudlab-setup.status
```

Install controller dependencies on the machine with SSH access to both nodes: `python3 -m pip install -r requirements.txt`. Ensure both `/local/repository` checkouts are clean and at the **same intended commit**. The controller checks revisions and artifact hashes; it does not update either checkout.

Plan a config without connecting to CloudLab:

```sh
python3 scripts/run_trial.py --victim cl-victim --attacker cl-sender \
  --config configs/cloudlab/mlx5/baseline/smoke.yaml --plan
```

Remove `--plan` to execute. Start with `baseline/smoke.yaml`; use the [mitigation guide](../configs/cloudlab/mlx5/mitigations/README.md) for table, sketch, validation and client studies. The [timing guide](../configs/cloudlab/mlx5/timing/README.md) covers the RTT timing and WAN emulation studies. Other mlx5 plans under `configs/cloudlab/mlx5/characterization/` vary queue count, capacity, map type and RSS prediction.

## What the controller checks

Each trial validates the configured NIC, applies queue count/RSS and IRQ affinity, disables RPS where configured, attaches a **fresh** limiter, exports the RSS key, runs the bounded workload, captures sender/XDP/NIC evidence, verifies it, and detaches. Source-key trials use `entries_per_lru` per possible CPU for local LRU; common LRU and hash controls use `max_entries`. The manifest records actual and effective capacity.

Trials are stored under the YAML's `controller.results_directory` with the config, commit, sender summary, RSS settings, counters, verdict and logs. A failed trial is retained for diagnosis. A `passed` verdict means the evidence met its validity checks; inspect the outcome before claiming protection.

Before interpreting results, confirm the recorded NIC driver and link, RSS transform and indirection, RX-queue/CPU placement, sender completion, XDP accounting and map memory. On older mlx5/ethtool combinations, the configured `symmetric-or-xor` RSS transform may not be reported directly. The controller exports it explicitly for those plans. `ready` alone does not establish correct RSS steering.

## Code and references

- `victim/ratelimit/README.md`: limiter modes, state, build and manual inspection.
- `attacker/trafficgen/README.md`: traffic profiles and RSS prediction.
- [CloudLab profiles](https://docs.cloudlab.us/creating-profiles.html), [control network](https://docs.cloudlab.us/control-net.html), [hardware](https://docs.cloudlab.us/hardware.html).
