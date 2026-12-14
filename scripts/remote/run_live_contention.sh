#!/usr/bin/env bash
set -euo pipefail

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$script_dir/common.sh"

repo=$1
address=$2
destination=$3
source_address=$4
flows=$5
packets_per_flow=$6
rate_pps=$7
rss_file=$8
source_port=$9
destination_port=${10}
flow_seed=${11}
summary=${12}

iface=$(find_experiment_interface "$address")
cd "$repo/attacker/trafficgen"
exec sudo ./trafficgen \
    --interface "$iface" \
    --profile source-flows \
    --dst "$destination" \
    --src "$source_address" \
    --key source \
    --proto udp \
    --keys "$flows" \
    --pkts-per-key "$packets_per_flow" \
    --rate "$rate_pps" \
    --rss-file "$rss_file" \
    --sport "$source_port" \
    --dport "$destination_port" \
    --flow-seed "$flow_seed" \
    --interleave \
    --summary "$summary"
