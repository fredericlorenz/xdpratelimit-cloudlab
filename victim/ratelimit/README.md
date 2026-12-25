# XDP GCRA rate limiter

This native-XDP limiter runs before the Linux network stack. It tracks sources by IPv4 address or five-tuple and applies GCRA rate/burst limits. Non-initial IPv4 fragments carry no ports, so five-tuple mode drops every fragment, including the first. Source-address mode limits every fragment under its source key. Attach only to the isolated experiment NIC; attaching to the management NIC may cut off SSH.

## State maps

| Mode | Values | Capacity policy |
|---|---|---|
| `shared-global` | Shared | Common LRU |
| `shared-local` | Shared | Per-CPU LRU |
| `percpu-global` | Per CPU | Common LRU |
| `percpu-local` | Per CPU | Per-CPU LRU |
| `hash-shared` | Shared | Non-evicting hash |
| `hash-percpu` | Per CPU | Non-evicting per-CPU hash |

`shared-local` is the primary RSS-steering mode: eviction is CPU-local while rate state is shared. `percpu-local` also splits each source's allowance by CPU. Non-evicting controls reject new keys when full. `--entries` sets total map `max_entries`; for local-LRU trials, the controller multiplies `entries_per_lru` by possible CPUs and records effective capacity on active CPUs.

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
overlap drops. Run both kernel checks with `sudo make check`. The loader selects the sketch BPF object when sketch rows are enabled; table and sketch cannot run together.

## Protected penalty table

Enable only with `--key source --map-mode shared-local`, for example `--protpen-table-buckets 16 --protpen-table-ways 4`. Buckets must be a power of two (1–65536); active ways are 1–8. SipHash-2-4 assigns each IP to one bucket using a fresh random 128-bit key. `--protpen-table-seed N` derives a repeatable key from a 64-bit seed; both halves are recorded. Hashing does not prevent bucket collisions or online probing.

Ordinary LRU hits skip the table. On a miss, XDP checks for an exact protected IP before sender validation and creation of new LRU state. A rate drop attempts to copy the source's exact GCRA timestamp into the table and delete its LRU entry. Protected traffic uses that timestamp until it earns full burst credit (`tat <= now`), when the slot may be reused. A full bucket leaves the source in the LRU and increments `promotion_full`.

A bucket spin lock serializes slot updates. A separate nonwaiting migration guard coordinates LRU misses and promotion; overlapping cold misses may drop and increment `guard_busy_drop`. Ordinary LRU hits do not take that guard. Each bucket physically reserves eight slots even if fewer ways are active: raw table bytes equal bucket count × bucket value size, plus map overhead. A specialized build could shrink the value after selecting a way count.

Repeat `--client-source IP` for up to four sources to count their XDP passes and drops. This observation map is allocated in both table and LRU builds for memory comparison.

## Sender validation

`--validate-senders` requires a UDP return-path proof before inserting a new source-IP key; it is off by default and supports source keys only. Exact 40-byte control packets use a shared GCRA budget (default 100 packets/s, burst 20) and separate counters. An unknown source without a valid permit is dropped before LRU insertion.

The echo endpoint returns an HMAC-protected challenge bound to source IP, destination IP, and UDP service. Its 40-byte reply is no larger than the request. The endpoint stores an absolute expiration in pinned `rl_auth`; repeating a response cannot extend it, but a replay within its lifetime can recreate a consumed permit. True one-time use needs receiver replay state. Permits can be evicted independently of limiter state. This is return-path validation, not ongoing source authentication or LRU-state protection.

For a manual trial, attach with `--validate-senders --validation-address 10.77.0.1 --validation-port 1234 --validation-pin /sys/fs/bpf/rl_auth_trial`; run `sudo python3 echo_endpoint.py --bind 10.77.0.1 --port 1234 --admission-pin /sys/fs/bpf/rl_auth_trial` on the victim, and `python3 sender_validation.py --source 10.77.0.2 --destination 10.77.0.1 --port 1234` on the sender before ordinary traffic. Stop the endpoint, detach XDP, and remove the pin afterward. The trial controller handles this lifecycle. The unknown-key admission workflow has not been adapted to this toggle.

## Build, inspect, and measure

```sh
cd victim/ratelimit
make
make test       # Python unit tests
export IFACE=$(ip -o -4 addr show | awk '$4 ~ /^10[.]77[.]0[.]1[/]/ {print $2; exit}')
sudo ./ratelimit --interface "$IFACE" --rate 100 --burst 10 --entries 1024 --key source --map-mode shared-local
sudo bpftool net show dev "$IFACE"
sudo bpftool map show name rl_state
sudo bpftool -j map dump name rl_stats | python3 stats.py
sudo bpftool -j map dump name rl_queue_stats | python3 stats.py
```

The loader refuses to replace an attached XDP program without `--replace`. Changing map mode recreates state; apply and export RSS after the final attachment. The CloudLab ConnectX-5 did not reproduce the earlier Proxmox virtIO RSS-replacement bug. `rl_stats` and `rl_queue_stats` capture aggregate and per-queue decisions; creation timestamps and insertions identify resets. `rl_auth_stats` covers validation.

For sender-validation processing cost on Linux, run `make benchmark` and `sudo taskset -c 0 ./ratelimit_bench ./ratelimit.bpf.o 100000 20 > overhead.json`. Its 20 paired, alternating `BPF_PROG_TEST_RUN` samples measure kernel duration for an established source on one CPU. The isolated CloudLab handshake trial separately measures client RTT. These do not measure NIC throughput, endpoint CPU, Internet latency, application throughput, or new-sender XDP cost.

## Audited eviction trial

Attach a fresh limiter with a positive trial ID and target audit, then configure/export RSS:

```sh
TRIAL_ID=$(date +%s%N)
sudo ./ratelimit --interface "$IFACE" --rate 1 --burst 10 --entries 64 --key source --map-mode shared-local --target-source 10.77.0.2 --trial-id "$TRIAL_ID"
sudo ethtool -X "$IFACE" equal 4
```

Keep unrelated IPv4 traffic off the experiment link; transfer sender summaries via management SSH. Capture the victim maps before any transfer over the experiment link. Resolve the attached program ID and run `sudo python3 verify_attack.py --summary "attack-${TRIAL_ID}.json" --program-id "$PROGRAM_ID" --expect either` (or use `--evidence` with frozen maps). A valid reset requires a prior rate drop, later reinsertion, unchanged queue/CPU, exact packet accounting, and retry before natural recovery. Validation also requires one consumed permit/insertion and rejection of every chaff packet. Use `--expect retained` for non-evicting controls.

Verification saves summary, evidence, and verdict under `results/<trial_id>/`; `--results-dir` and `--result-name` customize the archive. Existing folders are protected against overwrite and save failure exits nonzero. Retain the results in Git.

## RTT timing trial

`verify_timing.py` checks the victim side of a trafficgen `timing` run. Every packet the sender reports must reach XDP on the queue its labels predict and each queue must run on a single CPU. After the run, freeze the maps with `sudo python3 ../../scripts/remote/capture_evidence.py ../.. "$PROGRAM_ID" evidence.json`, then run `python3 verify_timing.py --summary timing.json --evidence evidence.json`. It prints the report, saves it with `--output` and exits with 1 when the accounting does not match.
