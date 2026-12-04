#!/usr/bin/env bash
set -euo pipefail

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$script_dir/common.sh"

repo=$1
trial_dir=$2
address=$3
queue_count=$4
rate_pps=$5
burst=$6
max_entries=$7
key_mode=$8
map_mode=$9
target_source=${10}
trial_id=${11}
input_transform=${12}
apply_equal=${13}

iface=$(find_experiment_interface "$address")
cd "$repo/victim/ratelimit"
attached_here=0
rollback_attachment() {
    local status=$?
    if (( status != 0 && attached_here )); then
        sudo ./ratelimit --interface "$iface" --detach ||
            echo "could not detach limiter after attachment failed" >&2
    fi
    return "$status"
}
trap rollback_attachment EXIT

sudo ./ratelimit \
    --interface "$iface" \
    --rate "$rate_pps" \
    --burst "$burst" \
    --entries "$max_entries" \
    --key "$key_mode" \
    --map-mode "$map_mode" \
    --target-source "$target_source" \
    --trial-id "$trial_id"
attached_here=1

# RSS cannot steer packets while receive hashing is disabled. Check it after
# attaching XDP because attachment can change the effective NIC configuration.
rxhash=$(ethtool -k "$iface" | awk '$1 == "receive-hashing:" {print $2; exit}')
if [[ $rxhash == off ]]; then
    sudo ethtool -K "$iface" rxhash on
fi
rxhash=$(ethtool -k "$iface" | awk '$1 == "receive-hashing:" {print $2; exit}')
if [[ $rxhash != on ]]; then
    printf 'receive hashing is not enabled on %s (state: %s)\n' \
        "$iface" "${rxhash:-unknown}" >&2
    exit 1
fi

if [[ $apply_equal == 1 ]]; then
    sudo ethtool -X "$iface" equal "$queue_count"
fi

transform_args=()
if [[ $input_transform != auto ]]; then
    transform_args=(--input-transform "$input_transform")
fi
sudo ethtool -x "$iface" | \
    python3 "$repo/attacker/trafficgen/extract_rss.py" "${transform_args[@]}" \
        > "$trial_dir/rss.conf"

{
    uname -a
    sudo ethtool -i "$iface"
    sudo ethtool -l "$iface"
    sudo ethtool -x "$iface"
    ethtool -k "$iface" | grep '^receive-hashing:'
    sudo ethtool -n "$iface" rx-flow-hash udp4
    sudo bpftool net show dev "$iface"
    test ! -f "$trial_dir/victim-nic-check.txt" || cat "$trial_dir/victim-nic-check.txt"
    test ! -f "$trial_dir/irq-map.txt" || cat "$trial_dir/irq-map.txt"
    for file in /sys/class/net/"$iface"/queues/rx-*/rps_cpus; do
        test -e "$file" || continue
        printf '%s=' "$file"
        cat "$file"
    done
} > "$trial_dir/victim-diagnostics.txt"
