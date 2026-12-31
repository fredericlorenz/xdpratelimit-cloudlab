# WAN RTT measurements for the RTT timing oracle

We cannot run the attack across the Internet. Instead we measure how a real path changes the quantity the oracle reads and add that measured noise to the queue effect measured on CloudLab. The oracle compares a loaded probe with a baseline probe, so the number that matters is the path's contribution to *loaded RTT minus baseline RTT*, measured with the attack's packet pattern.

| File | Runs on | Purpose |
| --- | --- | --- |
| `wan_echo_server.c` | your server (Linux) | Echoes probes with its kernel receive and send times and logs the arrival time of every probe and chaff packet |
| `wan_burst_client.c` | wired Mac or Linux client | Sends attack-shaped trials and records RTTs with kernel receive timestamps |
| `analyze_wan_bursts.py` | anywhere | Summarizes a trace: oracle delta noise for both baseline layouts, loss, server turnaround and burst arrival pattern |
| `estimate_wan_attack.py` | anywhere | Adds the measured WAN noise to CloudLab LAN deltas and estimates ranking quality and attack time |

Every packet starts with a 32-byte header (`wan_common.h`) that carries a run ID, the trial, the packet kind and its index within the burst. Probes go to the echo port (default 41234). Chaff goes to a second port (41235) that only logs arrivals and never replies. The server writes its kernel receive time and its send time into each echoed probe, so the client can subtract the server's own scheduling from the RTT.

## What one trial sends

Each trial sends its packets in this order:

1. **Waited baseline probe**, unless `--no-waited-baseline` is given. The client waits for its reply before going on, as the current oracle does.
2. **Pipelined baseline probe**, right before the burst.
3. **First half of the chaff burst**, 8 of the default 16 packets.
4. **Loaded probe**, in the middle of the burst.
5. **Second half of the chaff burst.**

Chaff is paced 10 µs apart (100 kpps) by default, as in the CloudLab runs. Every packet carries 32 bytes of UDP payload.

The two baselines give both possible oracle layouts in one trial:

- The **waited** baseline is how the oracle works today. Its reply must arrive before the burst, so on a WAN it is sent one full RTT (tens of ms) before the loaded probe.
- The **pipelined** baseline is sent about 100 µs before the loaded probe. Packets that close together usually share most of the path's queueing, so this layout may cancel much of the WAN noise. Using it would need a small trafficgen change, which is not made yet.

The client timestamps each send with `CLOCK_REALTIME` and each reply with the kernel receive timestamp:

- Linux: `SO_TIMESTAMPNS`, 1 ns resolution.
- macOS: `SO_TIMESTAMP`, 1 µs resolution.

## Build

```sh
make            # Linux: gcc or clang
make test       # Python unit tests
```

The JSON metadata uses `json_writer.c` from `attacker/trafficgen`, so build inside a full checkout.

## Server

The server answers only the client addresses you allow and exits after `--duration-s` (default 1 h). Ports above 1024 need no root.

```sh
./wan_echo_server --allow CLIENT_PUBLIC_IPV4 --log run1.log --duration-s 3600
```

- If the server has a firewall, open UDP 41234 and 41235 for the client's address only.
- The log is binary, 24 bytes per packet, with metadata in `run1.log.json`. A 10-minute run at a 5 ms trial interval logs about 50 MB.
- Receive timestamps come from `SO_TIMESTAMPNS` on Linux. Packets without a kernel timestamp are logged with the user-space time and flagged.

## Client (wired Linux machine)

Use a wired connection. `--interface NAME` binds the sockets to it and needs root.

```sh
# pilot, about 10 s
./wan_burst_client --server SERVER_IP --trials 200 --label pilot --output pilot

# current oracle layout plus pipelined baseline, 10 minutes (one trial per RTT)
./wan_burst_client --server SERVER_IP --duration-s 600 --trials 200000 \
    --label home-waited-1 --output home-waited-1

# pipelined baseline only, one trial every 5 ms as on CloudLab, 10 minutes
./wan_burst_client --server SERVER_IP --duration-s 600 --trials 200000 \
    --no-waited-baseline --label home-pipelined-1 --output home-pipelined-1
```

- With `--no-waited-baseline` the client sends about 3,600 packets/s (around 2 Mbit/s).
- Each run writes `PREFIX.csv` (one row per trial, empty fields for lost replies) and `PREFIX.json` (settings and counters).

## Analysis

```sh
python3 analyze_wan_bursts.py home-pipelined-1.csv --server-log run1.log --output home-pipelined-1-report.json
```

The report contains for each baseline layout (`waited` and `pipelined`):

- The distribution of the oracle delta (median, SD, robust SD, percentiles) with kernel timestamps and the server's turnaround removed.
- The same delta uncorrected and with user-space timestamps, for comparison.
- The delta's autocorrelation at lags of 1, 10 and 100 trials.

With `--server-log` it also describes how the burst arrived at the server:

- The chaff span.
- Whether the loaded probe kept its position in the middle of the chaff.
- How often the chaff was reordered.
- The gap between baseline and loaded probe, compared with the send gap.

## Estimate

```sh
python3 estimate_wan_attack.py \
    --trace 'home-pipelined-*.csv' --baseline pipelined \
    --lan-timing '../results/raw/cloudlab/connectx4-mlx5/timing-based/experiments/burst-8-16-20261211/*burst-16*/timing.json' \
    --pool 64 --same-fraction 0.25 --repeats 1,3,6,10,20,30 --aggregate median \
    --output estimate-home-pipelined.json
```

How each simulated attack is built:

- It draws all candidates from one CloudLab run, so the variation between runs carries over.
- Each candidate is measured in sequential passes. Repeat r of candidate j uses trace trial `start + r * pool + j`, so the repeats are spread in time and keep the trace's correlation.
- The WAN noise is the trace's kernel delta. The server turnaround is subtracted for the waited baseline only. The pipelined baseline and the loaded probe arrive within about 100 µs and the correction would only add the server's timestamp noise.

The output contains:

- The AUC and the precision of the top `pool * same_fraction` candidates.
- Trials, packets and time per attack, using the trace's own trial interval.

Useful settings:

- `--baseline waited` gives the current oracle layout.
- `--baseline none` scores the loaded RTT alone, without baseline subtraction. Slow path drift is then not cancelled.
- `--noise-scale 0` gives the LAN-only reference. Other values give a sensitivity check.

Overview of the recorded runs to a Hetzner server in Germany. The estimate uses eighteen 16-packet CloudLab runs, 64 candidates with 16 on the target queue, the median aggregate and 200 simulated attacks. A top-16 precision of 0.25 is chance. Without WAN noise it reaches 1.00 at 10 repeats.

| Client | Baseline | Trials | Delta robust SD | Top-16 precision, 10 / 30 repeats | Attack time, 30 repeats |
| --- | --- | --- | --- | --- | --- |
| Finland data center, Linux (3 runs) | waited | 70,612 | 57 µs | 0.88 / 0.94 | 49 s |
| Finland data center, Linux | pipelined | 120,000 | 2 µs | 1.00 / 1.00 | 10 s |
| Stockholm fibre, wired Linux | waited | 18,709 | 45 µs | 0.81 / 0.94 | 62 s |
| Stockholm fibre, wired Linux | pipelined | 120,000 | 0.3 µs | 1.00 / 1.00 | 10 s |
| Home, Linux laptop on Wi-Fi | waited | 17,387 | 255 µs | 0.50 / 0.62 | 64 s |
| Munich DSL, wired Mac | waited | 36,095 | 927 µs | 0.31 / 0.31 | 32 s |
| Munich DSL, wired Mac | pipelined | 119,985 | 16 µs | 0.31 / 0.75 | 10 s |

- The robust SD only describes the core of the noise. On the Munich path, 37% of the pipelined trials are more than 500 µs off, which limits the precision.
- The Munich path spread the 150 µs burst to about 1.5 ms at the server. The estimate does not model this.
- The Stockholm path compressed the burst to 31–64 µs and moved the two probes as one block. The loaded probe arrived after all chaff in the waited run and before all chaff in the pipelined run, so the pipelined row does not hold on this path.

## Limitations

- WAN noise and the queue effect are measured separately and added. The path is assumed not to change the victim-side effect, apart from burst spreading, which the server log reports.
- A home connection includes the access link and the home router. The Finland runs give the view of an attacker sending from a rented server.
- The realtime clock should not be stepped during a run (NTP slewing is fine). A clock step shows up as outlier RTTs in that run, so discard the run.
