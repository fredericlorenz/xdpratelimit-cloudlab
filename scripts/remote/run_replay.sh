#!/usr/bin/env bash
set -euo pipefail

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$script_dir/common.sh"

repo=$1
address=$2
destination=$3
source_port=$4
destination_port=$5
chaff_port=$6
schedule=$7
output=$8
cycles=$9
flush_network=${10}
flush_keys=${11}
seed=${12}
anchor_timeout_ms=${13}
timeout_ms=${14}
settle_ms=${15}
burst_packets=${16}
prefix_sizes=${17}

iface=$(find_experiment_interface "$address")
require_isolated_experiment_interface "$iface"
exec sudo python3 "$repo/attacker/trafficgen/no_key.py" replay-schedule \
    --interface "$iface" \
    --source "$address" \
    --destination "$destination" \
    --source-port "$source_port" \
    --destination-port "$destination_port" \
    --chaff-port "$chaff_port" \
    --sequence-file "$schedule" \
    --output "$output" \
    --cycles "$cycles" \
    --flush-network "$flush_network" \
    --flush-keys "$flush_keys" \
    --seed "$seed" \
    --anchor-timeout-ms "$anchor_timeout_ms" \
    --timeout-ms "$timeout_ms" \
    --settle-ms "$settle_ms" \
    --burst-packets "$burst_packets" \
    --prefix-sizes "$prefix_sizes" \
    --measure-timing
