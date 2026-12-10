#!/usr/bin/env bash
set -euo pipefail

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$script_dir/common.sh"

repo=$1
address=$2
trial_id=${3:-}
if [[ -n $trial_id && ! $trial_id =~ ^[0-9]+$ ]]; then
    echo "trial ID must be numeric" >&2
    exit 2
fi

iface=$(find_experiment_interface "$address")
cd "$repo/victim/ratelimit"
sudo ./ratelimit --interface "$iface" --detach
if [[ -n $trial_id ]]; then
    sudo rm -f -- /sys/fs/bpf/rl_auth_"$trial_id"
fi
