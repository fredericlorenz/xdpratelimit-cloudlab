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
validate_senders=${14:-0}
validation_port=${15:-}
validation_pps=${16:-100}
validation_burst=${17:-20}
protpen_table_buckets=${18:-0}
protpen_table_ways=${19:-4}
protpen_table_seed=${20:-}
sketch_rows=${21:-0}
sketch_columns=${22:-4096}
sketch_seed=${23:-}
program_variant=${24:-table}
# 0 leaves XDP off for a control run that still exports the same RSS setup
attach_program=${25:-1}
# Empty keeps the NIC's RSS key, a number sets a key derived from it
rss_key_seed=${26:-}

if [[ $attach_program != 0 && $attach_program != 1 ]]; then
    echo "attach_program must be 0 or 1" >&2
    exit 2
fi
if [[ -n $rss_key_seed && ! $rss_key_seed =~ ^[0-9]+$ ]]; then
    echo "rss_key_seed must be a non-negative integer" >&2
    exit 2
fi
if [[ $validate_senders != 0 && $validate_senders != 1 ]]; then
    echo "validate_senders must be 0 or 1" >&2
    exit 2
fi
sketch_args=()
if [[ $sketch_rows != 0 ]]; then
    sketch_args=(--sketch-rows "$sketch_rows" --sketch-columns "$sketch_columns")
    if [[ -n $sketch_seed ]]; then
        sketch_args+=(--sketch-seed "$sketch_seed")
    fi
fi

protpen_table_args=()
if [[ $protpen_table_buckets != 0 ]]; then
    protpen_table_args=(--protpen-table-buckets "$protpen_table_buckets"
                        --protpen-table-ways "$protpen_table_ways")
    if [[ -n $protpen_table_seed ]]; then
        protpen_table_args+=(--protpen-table-seed "$protpen_table_seed")
    fi
fi
program_args=()
if [[ ( $program_variant == sketch && $protpen_table_buckets != 0 ) ||
      ( $program_variant == table && $sketch_rows != 0 ) ]]; then
    echo "program_variant conflicts with the enabled penalty mode" >&2
    exit 2
fi
if [[ $program_variant == sketch && $sketch_rows == 0 ]]; then
    program_args=(--object ratelimit_sketch.bpf.o)
elif [[ $program_variant != table && $program_variant != sketch ]]; then
    echo "program_variant must be table or sketch" >&2
    exit 2
fi
admission_pin=
validation_args=()
if [[ $validate_senders == 1 ]]; then
    [[ $trial_id =~ ^[0-9]+$ && $validation_port =~ ^[0-9]+$ ]] || {
        echo "trial ID and validation port must be numeric" >&2
        exit 2
    }
    mountpoint -q /sys/fs/bpf || { echo "bpffs is not mounted at /sys/fs/bpf" >&2; exit 1; }
    admission_pin=/sys/fs/bpf/rl_auth_"$trial_id"
    validation_args=(--validate-senders --validation-address "$address"
                     --validation-port "$validation_port" --validation-pin "$admission_pin"
                     --validation-pps "$validation_pps" --validation-burst "$validation_burst")
fi

iface=$(find_experiment_interface "$address")
cd "$repo/victim/ratelimit"
attached_here=0
rollback_attachment() {
    local status=$?
    if (( status != 0 && attached_here )); then
        if sudo ./ratelimit --interface "$iface" --detach; then
            if [[ -n $admission_pin ]]; then
                sudo rm -f -- "$admission_pin" ||
                    echo "could not remove admission pin after attachment failed" >&2
            fi
        else
            echo "could not detach limiter after attachment failed" >&2
        fi
    fi
    return "$status"
}
trap rollback_attachment EXIT

if [[ $attach_program == 1 ]]; then
    sudo ./ratelimit \
        --interface "$iface" \
        --rate "$rate_pps" \
        --burst "$burst" \
        --entries "$max_entries" \
        --key "$key_mode" \
        --map-mode "$map_mode" \
        --target-source "$target_source" \
        --trial-id "$trial_id" \
        "${program_args[@]}" \
        "${validation_args[@]}" \
        "${protpen_table_args[@]}" \
        "${sketch_args[@]}"
    attached_here=1
else
    # A leftover program would turn the control into a limiter run
    link=$(sudo ip -details link show dev "$iface")
    if [[ $link == *prog/xdp* ]]; then
        echo "an XDP program is already attached to $iface" >&2
        exit 1
    fi
fi

# RSS cannot steer packets while receive hashing is disabled. Check it after
# attaching XDP because attachment can change the effective NIC configuration.
# awk reads all input, because an early exit can kill ethtool with SIGPIPE
rxhash=$(ethtool -k "$iface" | awk '$1 == "receive-hashing:" && !found {print $2; found = 1}')
if [[ $rxhash == off ]]; then
    sudo ethtool -K "$iface" rxhash on
fi
rxhash=$(ethtool -k "$iface" | awk '$1 == "receive-hashing:" && !found {print $2; found = 1}')
if [[ $rxhash != on ]]; then
    printf 'receive hashing is not enabled on %s (state: %s)\n' \
        "$iface" "${rxhash:-unknown}" >&2
    exit 1
fi

if [[ $apply_equal == 1 ]]; then
    sudo ethtool -X "$iface" equal "$queue_count"
fi

rss_key() {
    sudo ethtool -x "$iface" | awk 'found == 1 {print; found = 2} /^RSS hash key:/ {found = 1}'
}
if [[ -n $rss_key_seed ]]; then
    # The derived key keeps the length of the NIC's own key
    key=$(python3 -c '
import hashlib
import sys

size = len(sys.argv[1].split(":"))
key = hashlib.shake_256(f"rss-key-{sys.argv[2]}".encode()).digest(size)
print(":".join(f"{byte:02x}" for byte in key))
' "$(rss_key)" "$rss_key_seed")
    sudo ethtool -X "$iface" hkey "$key"
    if [[ $(rss_key) != "$key" ]]; then
        printf '%s did not take the seeded RSS key\n' "$iface" >&2
        exit 1
    fi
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
    git -C "$repo" rev-parse HEAD
    test ! -f "$trial_dir/victim-nic-check.txt" || cat "$trial_dir/victim-nic-check.txt"
    test ! -f "$trial_dir/irq-map.txt" || cat "$trial_dir/irq-map.txt"
    for file in /sys/class/net/"$iface"/queues/rx-*/rps_cpus; do
        test -e "$file" || continue
        printf '%s=' "$file"
        cat "$file"
    done
} > "$trial_dir/victim-diagnostics.txt"
