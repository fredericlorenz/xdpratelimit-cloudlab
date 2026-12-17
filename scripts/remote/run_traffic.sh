#!/usr/bin/env bash
set -euo pipefail

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$script_dir/common.sh"

repo=$1
address=$2
destination=$3
source_address=$4
key_mode=$5
protocol=$6
keys=$7
packets_per_key=$8
packet_size=$9
rate_pps=${10}
rss_file=${11}
source_port=${12}
destination_port=${13}
warmup_packets=${14}
retry_packets=${15}
deadline_ms=${16}
trial_id=${17}
chaff=${18}
target_queue=${19}
dry_run=${20}
summary=${21}
# The remaining arguments are optional trafficgen attack options
shift 21

iface=$(find_experiment_interface "$address")
require_isolated_experiment_interface "$iface"
cd "$repo/attacker/trafficgen"
command=(
    sudo ./trafficgen
    --interface "$iface"
    --profile attack
    --dst "$destination"
    --src "$source_address"
    --key "$key_mode"
    --proto "$protocol"
    --keys "$keys"
    --pkts-per-key "$packets_per_key"
    --rate "$rate_pps"
    --rss-file "$rss_file"
    --sport "$source_port"
    --dport "$destination_port"
    --warmup-pkts "$warmup_packets"
    --retry-pkts "$retry_packets"
    --deadline-ms "$deadline_ms"
    --trial-id "$trial_id"
    --chaff "$chaff"
    "$@"
)

if [[ -n $packet_size ]]; then
    command+=(--packet-size "$packet_size")
fi
if [[ -n $target_queue ]]; then
    command+=(--target-queue "$target_queue")
fi
if [[ $dry_run == 1 ]]; then
    command+=(--dry-run)
else
    command+=(--summary "$summary")
fi

exec "${command[@]}"
