# WAN RTT measurements for the RTT timing oracle

We cannot run the attack across the Internet. Instead we measure how a real path changes the quantity the oracle reads and add that measured noise to the queue effect measured on CloudLab. The oracle compares a loaded probe with a baseline probe, so the number that matters is the path's contribution to *loaded RTT minus baseline RTT*, measured with the attack's packet pattern.

| File | Runs on | Purpose |
| --- | --- | --- |
| `wan_echo_server.c` | your server (Linux) | Echoes probes with its kernel receive and send times and logs the arrival time of every probe and chaff packet |

Every packet starts with a 32-byte header (`wan_common.h`) that carries a run ID, the trial, the packet kind and its index within the burst. Probes go to the echo port (default 41234). Chaff goes to a second port (41235) that only logs arrivals and never replies. The server writes its kernel receive time and its send time into each echoed probe, so the client can subtract the server's own scheduling from the RTT.

## Build

```sh
make            # Linux: gcc or clang
make test       # Python unit tests
```

The server's JSON metadata uses `json_writer.c` from `attacker/trafficgen`, so build inside a full checkout.

## Server

The server answers only the client addresses you allow and exits after `--duration-s` (default 1 h). Ports above 1024 need no root.

```sh
./wan_echo_server --allow CLIENT_PUBLIC_IPV4 --log run1.log --duration-s 3600
```

- If the server has a firewall, open UDP 41234 and 41235 for the client's address only.
- The log is binary, 24 bytes per packet, with metadata in `run1.log.json`. A 10-minute run at a 5 ms trial interval logs about 50 MB.
- Receive timestamps come from `SO_TIMESTAMPNS` on Linux. Packets without a kernel timestamp are logged with the user-space time and flagged.
