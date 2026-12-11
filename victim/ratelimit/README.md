# XDP GCRA rate limiter

This component is the victim in the RSS/LRU experiment. It attaches a native XDP program that rate-limits packets with GCRA and stores state by source address or IPv4 five-tuple. The loader selects the eBPF map organization before loading the program.

Use it only on an isolated experiment interface. Attaching it to the management interface can disrupt remote access.

## Map modes

| Mode | Values | Capacity policy |
|---|---|---|
| `shared-global` | Shared | Common LRU |
| `shared-local` | Shared | Per-CPU LRU |
| `percpu-global` | Per CPU | Common LRU |
| `percpu-local` | Per CPU | Per-CPU LRU |
| `hash-shared` | Shared | Non-evicting hash |
| `hash-percpu` | Per CPU | Non-evicting per-CPU hash |

`shared-local` is the primary RSS-steering target because it isolates CPU-local eviction without also multiplying a client's allowance across CPUs. `percpu-local` is a comparison that combines local eviction with per-CPU values. Non-evicting modes are controls. Once full, they reject new keys instead of evicting existing state.

## Optional penalty sketch

With `--key source --map-mode shared-local`, pass `--sketch-rows 3 --sketch-columns 4096`
to enable it. Rows: 1..4; columns: a power of two from 16..65536. The loader
records a random seed unless `--sketch-seed N` fixes it. Raw memory is
`8 * rows * columns + 4 * columns` bytes, plus map overhead.

An existing LRU entry decides admission by its own GCRA timestamp; accepted packets
also raise one sketch timestamp per row. On an LRU miss, the sketch decides admission
and seeds the new entry from the minimum row timestamp. A packet
overlapping another in its first-row partition drops. Validation control
packets bypass the sketch; unvalidated misses are rejected before reading
sketch timestamps.

Collisions across all rows and overlapping packets can drop innocent packets. The
hash seed is not cryptographic, and bounded memory cannot guarantee exact fairness
for unlimited identities. The verifier distinguishes sketch-protected drops from
overlap drops. Run the isolated kernel check with `sudo make check`.

## Optional sender validation

`--validate-senders` (source keys only) requires a UDP return-path proof before
creating a new `rl_state` key. A shared GCRA budget limits 40-byte control packets;
unknown sources without a permit drop before state insertion. The echo endpoint
issues an HMAC challenge bound to the source, destination and service. Its permit
expires after 10 seconds by default and is consumed on insertion. Replaying a
response within that window can grant another permit. Validation neither
authenticates later packets nor preserves an LRU entry after eviction. Set
`limiter.validate_senders: true` to let the trial controller manage the endpoint
and bpffs pin.

## Sender-validation processing cost

On a Linux experiment host, run the isolated hot-path benchmark with a fixed CPU assignment and repeat it across several runs:

```sh
make benchmark
sudo taskset -c 0 ./ratelimit_bench ./ratelimit.bpf.o 100000 20 > overhead.json
```

The paired JSON measures kernel-reported time for an existing source with validation
off/on. It excludes the handshake, endpoint work and NIC throughput. The focused
CloudLab handshake suite measures client-observed exchange latency separately.

The loader's `--entries` option always sets the map's total `max_entries`. For local-LRU modes, the experiment controller instead accepts `limiter.entries_per_lru` and derives `max_entries` by multiplying it by the victim's possible CPU count. It records the requested per-LRU capacity, derived and actual map sizes, and the effective capacity of the configured active CPUs. Common-LRU and non-evicting modes use `limiter.max_entries` directly.

## Build and attach

```sh
cd victim/ratelimit
make

export IFACE=$(ip -o -4 addr show | awk '$4 ~ /^10\.77\.0\.1\// {print $2; exit}')

sudo ./ratelimit --interface "$IFACE" --rate 100 --burst 10 --entries 1024 --key source --map-mode shared-local
```

The loader refuses to overwrite an existing XDP program unless `--replace` is supplied. Changing map mode creates a new state map and resets limiter state. After the final attachment or replacement, apply and export the intended RSS configuration.

The RSS replacement bug documented for the Proxmox virtIO setup was not reproduced on the CloudLab `c6525-25g` Mellanox ConnectX-5 NIC: after replacing XDP without reapplying RSS, the forced queue-0 table still delivered all 256 test packets to queue 0. The follow-up queue-0 reapplication and queue-1 table controls also passed.

Inspect the attached program and counters with:

```sh
sudo bpftool net show dev "$IFACE"
sudo bpftool map show name rl_state
sudo bpftool -j map dump name rl_stats | python3 stats.py
sudo bpftool -j map dump name rl_queue_stats | python3 stats.py
```

`rl_stats` contains aggregate per-CPU counters. `rl_queue_stats` is indexed by RX queue and is used to validate queue-to-CPU placement. `map_inserts` and state creation timestamps distinguish eviction and reinsertion from natural rate recovery.
`rl_auth_stats` separately records validation-control admissions and drops, unvalidated new-key drops and consumed permits.

## Audited eviction trial

Attach a fresh limiter with a unique trial ID and persistent auditing for the real attacker address:

```sh
TRIAL_ID=$(date +%s%N)
printf 'TRIAL_ID=%s\n' "$TRIAL_ID"

sudo ./ratelimit --interface "$IFACE" --rate 1 --burst 10 --entries 64 --key source --map-mode shared-local --target-source 10.77.0.2 --trial-id "$TRIAL_ID"
sudo ethtool -X "$IFACE" equal 4
```

Export the resulting RSS configuration, run the attack once with the same trial ID, and keep unrelated IPv4 traffic off the experiment interface. Transfer the sender summary through the management network, then resolve the attached program and verify the live maps:

```sh
PROGRAM_ID=$(sudo ip -details link show dev "$IFACE" | awk '/prog\/xdp/ {for (i=1; i<=NF; i++) if ($i=="id") {print $(i+1); exit}}')

sudo python3 verify_attack.py --summary "attack-${TRIAL_ID}.json" --program-id "$PROGRAM_ID" --expect reset
```

For a positive integer trial ID, verification automatically creates `results/<trial_id>/` in this private repository and saves `summary.json`, the available `evidence.json`, and `verification.json`. Use `--results-dir` to choose the archive root and `--result-name` to name the folder `<result-name>-<trial_id>`. These files retain the captured configuration, packet counts and outcome, including invalid or unsuccessful trials. Existing run folders are protected against overwrites. A save failure returns a nonzero exit status. Commit the [results](../../results/) to retain them in Git. For CloudLab, transfer the summary and frozen evidence through management and run this private checkout's verifier with `--evidence`.

A valid reset requires a target drop before chaff, a second target initialization and map insertion, unchanged queue/CPU placement, exact packet accounting and retry processing before natural recovery. Use `--expect retained` for non-evicting controls and `--expect either` when measuring reset probability.
With sender validation enabled, verification also requires one consumed permit, one state-map insertion and an admission rejection for every chaff packet.

If the sender summary cannot be transferred exclusively through management, capture the victim maps before any transfer. Packets from the audited source over the experiment link invalidate exact accounting.

Detach with:

```sh
sudo ./ratelimit --interface "$IFACE" --detach
```
