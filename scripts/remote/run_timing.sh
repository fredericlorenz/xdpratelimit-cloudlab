#!/usr/bin/env bash
set -euo pipefail

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$script_dir/common.sh"

repo=$1
address=$2
destination=$3
source_address=$4
key_mode=$5
keys=$6
packets_per_key=$7
packet_size=$8
rate_pps=$9
rss_file=${10}
source_port=${11}
target_queue=${12}
destination_port=${13}
burst_destination_port=${14}
trials=${15}
timeout_ms=${16}
anchor_timeout_ms=${17}
interval_ms=${18}
seed=${19}
fresh_keys=${20}
paired_trials=${21}
blind_candidates=${22}
order_seed=${23}
prefill_keys=${24}
probe_placement=${25}
passes=${26}
adjacent_passes=${27}
loaded_probes=${28}
dry_run=${29}
summary=${30}

iface=$(find_experiment_interface "$address")
require_isolated_experiment_interface "$iface"
cd "$repo/attacker/trafficgen"
command=(
    sudo ./trafficgen
    --interface "$iface"
    --profile timing
    --dst "$destination"
    --src "$source_address"
    --key "$key_mode"
    --proto udp
    --keys "$keys"
    --pkts-per-key "$packets_per_key"
    --rate "$rate_pps"
    --rss-file "$rss_file"
    --sport "$source_port"
    --dport "$destination_port"
    --burst-dport "$burst_destination_port"
    --trials "$trials"
    --timeout-ms "$timeout_ms"
    --anchor-timeout-ms "$anchor_timeout_ms"
    --interval-ms "$interval_ms"
    --seed "$seed"
    --order-seed "$order_seed"
    --prefill-keys "$prefill_keys"
    --probe-placement "$probe_placement"
    --passes "$passes"
    --loaded-probes "$loaded_probes"
)

if [[ -n $packet_size ]]; then
    command+=(--packet-size "$packet_size")
fi
if [[ -n $target_queue ]]; then
    command+=(--target-queue "$target_queue")
fi

if [[ $fresh_keys == 1 ]]; then
    command+=(--fresh-keys)
fi
if [[ $paired_trials == 1 ]]; then
    command+=(--paired-trials)
fi
if [[ $blind_candidates == 1 ]]; then
    command+=(--blind-candidates)
fi
if [[ $adjacent_passes == 1 ]]; then
    command+=(--adjacent-passes)
fi

if [[ $dry_run == 1 ]]; then
    command+=(--dry-run)
else
    command+=(--summary "$summary")
fi

exec "${command[@]}"
