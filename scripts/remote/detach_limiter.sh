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
status=0
if ! sudo ./ratelimit --interface "$iface" --detach; then
    echo "could not detach limiter" >&2
    status=1
fi
if [[ -n $trial_id ]]; then
    if ! sudo rm -f -- /sys/fs/bpf/rl_auth_"$trial_id"; then
        echo "could not remove admission pin" >&2
        status=1
    fi
fi
exit "$status"
