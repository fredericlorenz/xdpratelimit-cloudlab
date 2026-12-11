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

## Optional protected timestamp sketch

With `--key source --map-mode shared-local`, pass `--shadow-rows 3 --shadow-columns 4096`
to enable a bounded, shared timestamp sketch. `--shadow-seed N` fixes the hash seed
for a reproducible trial; otherwise the loader chooses a new random seed and records
it in `rl_config`. The number of rows is 1..4 and columns must be a power of two
from 16..65536. The raw sketch uses `8 * rows * columns` bytes; its overlap guard
uses another `4 * columns` bytes, before map overhead.

Each packet must pass both its `rl_state` GCRA check and the sketch check. Accepted
packets raise one timestamp in every row. After a miss, the minimum row timestamp
is inherited as the new entry's starting debt; a miss during concurrent activity
in its first-row partition is dropped. One-row collisions are ignored when another
row is lower, but collisions in every row can delay an innocent source. The stored
timestamps never decrease; their debt expires as monotonic time advances. Sender
validation control packets do not touch the sketch, and unvalidated misses are
rejected before the sketch is consulted.

This is an experimental mitigation rather than a proof of exact per-source service:
collisions, concurrent processing, and the extra shared-map accesses must be measured.
The fast hash is seeded for independent trial layouts, not cryptographic protection
against an adaptive adversary. Pre-reservation and overlapping misses can cause
conservative drops. No bounded state can provide exact per-source fairness to an
unbounded set of identities.
The verifier reports `protected` for a target whose LRU entry disappeared but whose
retry was rejected by the sketch, and `busy` for a drop by the overlap guard. The
non-evicting `hash-shared` mode remains the exact fail-closed control.

Run the kernel-level sketch behavior check with `sudo make check`; it uses
`BPF_PROG_TEST_RUN` without attaching an interface.

## Optional sender validation

`--validate-senders` requires a short UDP return-path proof before a new source-IP key is inserted into `rl_state`. It is off by default and currently supports `--key source` only. XDP admits only exact 40-byte validation requests and responses for the configured destination and port, subject to one shared GCRA budget (`--validation-pps 100 --validation-burst 20` by default). These control packets use `rl_auth_stats`, not the attack trial's normal packet counters. All other packets from an unknown, unvalidated source are dropped before state insertion.

The echo endpoint creates an HMAC-protected challenge bound to the source IP, destination IP and UDP service. Its 40-byte reply is no larger than the request. The response is valid for `--validation-lifetime-seconds` (default: 10) from issuance; trials set `limiter.validation_lifetime_seconds`. The endpoint writes that **absolute** expiration into the pinned `rl_auth` map using one open libbpf descriptor; presenting the same response again cannot extend it. XDP consumes the permit on a successful new-key insertion. A replay can recreate that permit within its validity window; true one-time use requires receiver replay state. The map can evict permits without changing rate-limit state. This is return-path validation, not authentication of every later packet, and it does not protect a validated sender's `rl_state` entry from LRU eviction.

For a manual experiment, mount bpffs at `/sys/fs/bpf`, attach with the usual limiter options plus `--validate-senders --validation-address 10.77.0.1 --validation-port 1234 --validation-pin /sys/fs/bpf/rl_auth_trial`, then run `sudo python3 echo_endpoint.py` on the victim with `--bind 10.77.0.1 --port 1234 --admission-pin /sys/fs/bpf/rl_auth_trial`. On the sender, run `python3 sender_validation.py --source 10.77.0.2 --destination 10.77.0.1 --port 1234` before ordinary traffic. Stop the endpoint, detach XDP and remove the pin after the trial. The controller performs this lifecycle automatically for `limiter.validate_senders: true`.
The matched experiment configuration uses the standard trial controller; the no-key workflow has its own admission assumptions and has not been adapted to this toggle.

## Sender-validation processing cost

On a Linux experiment host, run the isolated hot-path benchmark with a fixed CPU assignment and repeat it across several runs:

```sh
make benchmark
sudo taskset -c 0 ./ratelimit_bench ./ratelimit.bpf.o 100000 20 > overhead.json
```

The JSON contains paired kernel-reported durations with validation off and on. Each pair uses the same loaded XDP program and a pre-existing source entry; the order alternates to reduce drift. Compare paired differences, not separate unpaired runs. This uses `BPF_PROG_TEST_RUN` and does not attach to an interface, so it measures the established-source XDP path only. It does not measure challenge latency, userspace CPU cost, NIC throughput or end-to-end delay.

The isolated CloudLab suite separately measures client-observed latency for the complete request/challenge/response/acknowledgement exchange. It pairs each handshake sample with an established-source application RTT and verifies the sample count against XDP control counters. These measurements support claims about handshake latency on the isolated link and the kernel-reported established-source XDP cost on the tested kernel and CPU. They do not establish Internet latency, maximum packet rate, NIC line-rate overhead, endpoint CPU cost or application throughput.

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
