#!/usr/bin/env bash
set -euo pipefail

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$script_dir/common.sh"

action=$1
primary=$2
shift 2
iface=$(find_experiment_interface "$primary")
aliases=()
for address in "$@"; do
    [[ $address == "$primary" ]] || aliases+=("$address")
done

case $action in
    add)
        for address in "${aliases[@]}"; do
            if ip -o address show dev "$iface" | grep -qw "$address/24"; then
                echo "refusing to replace pre-existing sender address $address" >&2
                exit 1
            fi
        done
        added=()
        rollback() {
            for address in "${added[@]}"; do
                sudo ip address del "$address/24" dev "$iface" 2>/dev/null || true
            done
        }
        trap rollback ERR
        for address in "${aliases[@]}"; do
            sudo ip address replace "$address/24" dev "$iface"
            added+=("$address")
        done
        trap - ERR
        ;;
    remove)
        failed=0
        for address in "${aliases[@]}"; do
            if ! sudo ip address del "$address/24" dev "$iface"; then
                echo "could not remove sender address $address" >&2
                failed=1
            fi
        done
        exit "$failed"
        ;;
    *)
        echo "usage: $0 add|remove PRIMARY [ALIAS ...]" >&2
        exit 2
        ;;
esac
