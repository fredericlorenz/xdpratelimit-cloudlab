# WAN RTT measurements for the RTT timing oracle

We cannot run the attack across the Internet. Instead we measure how a real path changes the quantity the oracle reads and add that measured noise to the queue effect measured on CloudLab. The oracle compares a loaded probe with a baseline probe, so the number that matters is the path's contribution to *loaded RTT minus baseline RTT*, measured with the attack's packet pattern.

| File | Runs on | Purpose |
| --- | --- | --- |
| `wan_echo_server.c` | your server (Linux) | Echoes probes with its kernel receive and send times and logs the arrival time of every probe and chaff packet |
| `wan_burst_client.c` | wired Mac or Linux client | Sends attack-shaped trials and records RTTs with kernel receive timestamps |
| `analyze_wan_bursts.py` | anywhere | Summarizes a trace: oracle delta noise for both baseline layouts, loss, server turnaround and burst arrival pattern |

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

The report contains for each baseline layout:

- The distribution of the oracle delta (median, SD, robust SD, percentiles) with kernel timestamps and the server's turnaround removed.
- The same delta uncorrected and with user-space timestamps, for comparison.
- The delta's autocorrelation at lags of 1, 10 and 100 trials.

With `--server-log` it also describes how the burst arrived at the server:

- The chaff span.
- Whether the loaded probe kept its position in the middle of the chaff.
- How often the chaff was reordered.
- The gap between baseline and loaded probe, compared with the send gap.
