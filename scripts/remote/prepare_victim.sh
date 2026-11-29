#!/usr/bin/env bash
set -euo pipefail

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$script_dir/common.sh"

trial_dir=$1
address=$2
queue_count=$3
stop_irqbalance=$4
disable_rps=$5
irq_enabled=$6
irq_pattern=$7
irq_cpus_csv=$8
shift 8
blackhole_routes=("$@")

mkdir -p "$trial_dir"
iface=$(find_experiment_interface "$address")

if [[ $stop_irqbalance == 1 ]] && \
        systemctl list-unit-files irqbalance.service >/dev/null 2>&1; then
    sudo systemctl stop irqbalance
fi
sudo ethtool -L "$iface" combined "$queue_count"

if [[ $disable_rps == 1 ]]; then
    for file in /sys/class/net/"$iface"/queues/rx-*/rps_cpus; do
        test -e "$file" || continue
        printf '0\n' | sudo tee "$file" >/dev/null
    done
fi

for route in "${blackhole_routes[@]}"; do
    sudo ip route replace blackhole "$route"
done

if [[ $irq_enabled == 1 ]]; then
    IFS=, read -r -a irq_cpus <<< "$irq_cpus_csv"
    device_path=$(readlink -f "/sys/class/net/$iface/device")
    irq_dir=
    search_path=$device_path
    while [[ -n $search_path && $search_path != / ]]; do
        if [[ -d $search_path/msi_irqs ]]; then
            irq_dir=$search_path/msi_irqs
            break
        fi
        search_path=$(dirname "$search_path")
    done
    if [[ -z $irq_dir ]]; then
        printf 'no MSI IRQ directory in the device ancestry for %s (%s)\n' \
            "$iface" "$device_path" >&2
        exit 1
    fi
    mapfile -t interface_irqs < <(
        for irq_path in "$irq_dir"/*; do
            [[ -e $irq_path ]] && basename "$irq_path"
        done | sort -n
    )
    if [[ ${#interface_irqs[@]} -eq 0 ]]; then
        printf 'no MSI IRQs found for experiment interface %s\n' "$iface" >&2
        exit 1
    fi

    for queue in "${!irq_cpus[@]}"; do
        cpu=${irq_cpus[$queue]}
        pattern=${irq_pattern//\{queue\}/$queue}
        irq_matches=()
        for irq in "${interface_irqs[@]}"; do
            line=$(awk -v irq="$irq" '$1 == irq ":" {print; exit}' /proc/interrupts)
            [[ $line == *"$pattern"* ]] && irq_matches+=("$irq")
        done
        if [[ ${#irq_matches[@]} -ne 1 ]]; then
            printf 'expected one IRQ for queue %s pattern %s\n' "$queue" "$pattern" >&2
            exit 1
        fi

        irq=${irq_matches[0]}
        printf '%s\n' "$cpu" | sudo tee "/proc/irq/$irq/smp_affinity_list" >/dev/null
        effective=$(cat "/proc/irq/$irq/effective_affinity_list")
        test "$effective" = "$cpu"
        printf 'queue=%s irq=%s cpu=%s effective=%s\n' \
            "$queue" "$irq" "$cpu" "$effective" >> "$trial_dir/irq-map.txt"
    done
fi

printf '%s\n' "$iface"
