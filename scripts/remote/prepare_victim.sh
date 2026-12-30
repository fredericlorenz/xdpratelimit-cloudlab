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
irq_match_mode=$7
irq_pattern=$8
irq_cpus_csv=$9
shift 9
expected_driver=$1
expected_model=$2
expected_link_speed=$3
shift 3
blackhole_routes=("$@")

install -d -m 0700 "$trial_dir"
iface=$(find_experiment_interface "$address")
require_isolated_experiment_interface "$iface"

if [[ -n $expected_driver || -n $expected_model || -n $expected_link_speed ]]; then
    if [[ -z $expected_driver || -z $expected_model ||
            ! $expected_link_speed =~ ^[0-9]+$ ]]; then
        echo "expected NIC driver, model and link speed must all be configured" >&2
        exit 1
    fi

    driver_info=$(ethtool -i "$iface")
    actual_driver=$(awk '$1 == "driver:" {print $2; exit}' <<< "$driver_info")
    bus_info=$(awk '$1 == "bus-info:" {$1 = ""; sub(/^ /, ""); print; exit}' \
        <<< "$driver_info")
    if [[ $actual_driver != "$expected_driver" ]]; then
        printf 'unexpected NIC driver on %s: expected %s, found %s\n' \
            "$iface" "$expected_driver" "${actual_driver:-unknown}" >&2
        exit 1
    fi
    if [[ -z $bus_info ]]; then
        printf 'ethtool did not report PCI bus information for %s\n' "$iface" >&2
        exit 1
    fi

    pci_info=$(lspci -Dnn -s "$bus_info")
    if ! grep -Fqi -- "$expected_model" <<< "$pci_info"; then
        printf 'unexpected NIC model on %s: expected %s; PCI reports: %s\n' \
            "$iface" "$expected_model" "${pci_info:-unknown}" >&2
        exit 1
    fi

    link_info=$(sudo ethtool "$iface")
    actual_link=$(awk -F': ' '$1 ~ /^[[:space:]]*Link detected$/ {print tolower($2); exit}' \
        <<< "$link_info")
    actual_speed=$(awk -F': ' '$1 ~ /^[[:space:]]*Speed$/ {
        gsub(/[^0-9]/, "", $2)
        print $2
        exit
    }' <<< "$link_info")
    if [[ $actual_link != yes || $actual_speed != "$expected_link_speed" ]]; then
        printf 'unexpected link on %s: expected up at %s Mb/s, found %s at %s Mb/s\n' \
            "$iface" "$expected_link_speed" "${actual_link:-unknown}" \
            "${actual_speed:-unknown}" >&2
        exit 1
    fi
    printf 'NIC check passed: interface=%s driver=%s link=%s Mb/s\nPCI device: %s\n' \
        "$iface" "$actual_driver" "$actual_speed" "$pci_info" |
        tee "$trial_dir/victim-nic-check.txt"
fi

irq_cpus=()
irq_numbers=()
irq_patterns=()
original_irq_affinities=()
if [[ $irq_enabled == 1 ]]; then
    IFS=, read -r -a irq_cpus <<< "$irq_cpus_csv"
    if [[ $irq_match_mode != name && $irq_match_mode != ordinal ]]; then
        printf 'unsupported IRQ match mode: %s\n' "$irq_match_mode" >&2
        exit 1
    fi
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

    ordinal_matches=()
    if [[ $irq_match_mode == ordinal ]]; then
        for irq in "${interface_irqs[@]}"; do
            line=$(awk -v irq="$irq" '$1 == irq ":" {print; exit}' /proc/interrupts)
            [[ $line == *"$irq_pattern"* ]] && ordinal_matches+=("$irq")
        done
        if [[ ${#ordinal_matches[@]} -lt ${#irq_cpus[@]} ]]; then
            printf 'expected at least %s ordered IRQs for %s pattern %s; found %s\n' \
                "${#irq_cpus[@]}" "$iface" "$irq_pattern" \
                "${#ordinal_matches[@]}" >&2
            exit 1
        fi
    fi

    for queue in "${!irq_cpus[@]}"; do
        if [[ $irq_match_mode == ordinal ]]; then
            pattern=$irq_pattern
            irq_matches=("${ordinal_matches[$queue]}")
        else
            pattern=${irq_pattern//\{queue\}/$queue}
            irq_matches=()
            for irq in "${interface_irqs[@]}"; do
                line=$(awk -v irq="$irq" '$1 == irq ":" {print; exit}' /proc/interrupts)
                if [[ $line == *"$pattern"* ]]; then
                    pattern_suffix=${line#*"$pattern"}
                    if [[ ! $pattern_suffix =~ ^[0-9] ]]; then
                        irq_matches+=("$irq")
                    fi
                fi
            done
        fi
        if [[ ${#irq_matches[@]} -ne 1 ]]; then
            printf 'expected one IRQ for %s queue %s pattern %s; found %s on that interface\n' \
                "$iface" "$queue" "$pattern" "${#irq_matches[@]}" >&2
            exit 1
        fi

        irq=${irq_matches[0]}
        affinity_file=/proc/irq/"$irq"/smp_affinity_list
        if [[ ! -r $affinity_file ]]; then
            printf 'IRQ %s for %s queue %s has no readable affinity\n' \
                "$irq" "$iface" "$queue" >&2
            exit 1
        fi
        irq_numbers+=("$irq")
        irq_patterns+=("$pattern")
        original_irq_affinities+=("$(cat "$affinity_file")")
    done
fi

channels=$(ethtool -l "$iface")
original_combined=$(awk '
    /Current hardware settings:/ {current = 1; next}
    /Pre-set maximums:/ {current = 0}
    current && $1 == "Combined:" {print $2; exit}
' <<< "$channels")
if [[ ! $original_combined =~ ^[0-9]+$ ]]; then
    printf 'could not determine current combined channel count for %s\n' "$iface" >&2
    exit 1
fi

original_routes=()
for route in "${blackhole_routes[@]}"; do
    original_routes+=("$(ip -o route show exact "$route")")
done

irqbalance_available=0
irqbalance_was_active=0
if systemctl list-unit-files irqbalance.service >/dev/null 2>&1; then
    irqbalance_available=1
    systemctl is-active --quiet irqbalance && irqbalance_was_active=1
fi

channels_changed=0
rps_writes=0
routes_replaced=0
irq_writes=0
irqbalance_changed=0

rollback_on_error() {
    local status=$?
    if (( status == 0 )); then
        return
    fi

    trap - EXIT
    set +e
    if (( channels_changed )); then
        sudo ethtool -L "$iface" combined "$original_combined" ||
            echo "rollback failed: restoring combined channels on $iface" >&2
    fi
    for ((index = 0; index < rps_writes; index++)); do
        file=${original_rps_files[$index]}
        printf '%s\n' "${original_rps_values[$index]}" |
            sudo tee "$file" >/dev/null ||
            echo "rollback failed: restoring $file" >&2
    done
    for ((index = 0; index < irq_writes; index++)); do
        irq=${irq_numbers[$index]}
        line=$(awk -v irq="$irq" '$1 == irq ":" {print; exit}' /proc/interrupts)
        if [[ -e $irq_dir/$irq && $line == *"${irq_patterns[$index]}"* ]]; then
            printf '%s\n' "${original_irq_affinities[$index]}" |
                sudo tee "/proc/irq/$irq/smp_affinity_list" >/dev/null ||
                echo "rollback failed: restoring affinity for IRQ $irq" >&2
        else
            echo "rollback failed: IRQ $irq no longer matches its original queue on $iface" >&2
        fi
    done
    for ((index = routes_replaced - 1; index >= 0; index--)); do
        route=${blackhole_routes[$index]}
        original_route=${original_routes[$index]}
        if ! current_route=$(ip -o route show exact "$route"); then
            echo "rollback failed: reading current route for $route" >&2
            continue
        fi
        [[ $current_route != "$original_route" ]] || continue
        if ! sudo ip route del blackhole "$route"; then
            echo "rollback failed: removing replacement route for $route" >&2
            continue
        fi
        if [[ -n $original_route ]]; then
            while IFS= read -r route_line; do
                read -r -a route_args <<< "$route_line"
                sudo ip route replace "${route_args[@]}" ||
                    echo "rollback failed: restoring route $route_line" >&2
            done <<< "$original_route"
        fi
    done
    if (( irqbalance_changed && irqbalance_available )); then
        if (( irqbalance_was_active )); then
            sudo systemctl start irqbalance ||
                echo "rollback failed: restarting irqbalance" >&2
        else
            sudo systemctl stop irqbalance ||
                echo "rollback failed: restoring irqbalance stopped state" >&2
        fi
    fi
    exit "$status"
}
trap rollback_on_error EXIT

if [[ $stop_irqbalance == 1 ]] && (( irqbalance_available )); then
    irqbalance_changed=1
    sudo systemctl stop irqbalance
fi

# mlx5 rejects channel reductions while RSS still references queues being removed.
if (( queue_count < original_combined )); then
    sudo ethtool -X "$iface" equal "$queue_count"
fi

channels_changed=1
sudo ethtool -L "$iface" combined "$queue_count"

if [[ $irq_enabled == 1 && $irq_match_mode == ordinal ]]; then
    current_ordinal_irqs=()
    while IFS= read -r irq; do
        line=$(awk -v irq="$irq" '$1 == irq ":" {print; exit}' /proc/interrupts)
        [[ $line == *"$irq_pattern"* ]] && current_ordinal_irqs+=("$irq")
    done < <(
        for irq_path in "$irq_dir"/*; do
            [[ -e $irq_path ]] && basename "$irq_path"
        done | sort -n
    )
    if [[ ${#current_ordinal_irqs[@]} -ne ${#irq_cpus[@]} ]]; then
        printf 'expected %s ordered IRQs for %s after channel setup; found %s\n' \
            "${#irq_cpus[@]}" "$iface" "${#current_ordinal_irqs[@]}" >&2
        exit 1
    fi
    for queue in "${!irq_cpus[@]}"; do
        if [[ ${current_ordinal_irqs[$queue]} != "${irq_numbers[$queue]}" ]]; then
            printf 'ordered IRQ for %s queue %s changed from %s to %s during channel setup\n' \
                "$iface" "$queue" "${irq_numbers[$queue]}" \
                "${current_ordinal_irqs[$queue]}" >&2
            exit 1
        fi
    done
fi

if [[ $disable_rps == 1 ]]; then
    original_rps_files=()
    original_rps_values=()
    for file in /sys/class/net/"$iface"/queues/rx-*/rps_cpus; do
        [[ -e $file ]] || continue
        original_rps_files+=("$file")
        original_rps_values+=("$(cat "$file")")
    done

    for index in "${!original_rps_files[@]}"; do
        file=${original_rps_files[$index]}
        rps_writes=$((rps_writes + 1))
        printf '0\n' | sudo tee "$file" >/dev/null
    done
fi

for route in "${blackhole_routes[@]}"; do
    sudo ip route replace blackhole "$route"
    routes_replaced=$((routes_replaced + 1))
done

if [[ $irq_enabled == 1 ]]; then
    for queue in "${!irq_cpus[@]}"; do
        irq=${irq_numbers[$queue]}
        cpu=${irq_cpus[$queue]}
        pattern=${irq_patterns[$queue]}
        line=$(awk -v irq="$irq" '$1 == irq ":" {print; exit}' /proc/interrupts)
        if [[ ! -e $irq_dir/$irq || $line != *"$pattern"* ]]; then
            printf 'IRQ %s no longer matches %s queue %s after channel setup\n' \
                "$irq" "$iface" "$queue" >&2
            exit 1
        fi
        irq_writes=$((irq_writes + 1))
        printf '%s\n' "$cpu" |
            sudo tee "/proc/irq/$irq/smp_affinity_list" >/dev/null
        effective=$(cat "/proc/irq/$irq/effective_affinity_list")
        if [[ $effective != "$cpu" ]]; then
            printf 'IRQ %s effective affinity is %s, expected %s\n' \
                "$irq" "$effective" "$cpu" >&2
            exit 1
        fi
        printf 'queue=%s irq=%s cpu=%s effective=%s\n' \
            "$queue" "$irq" "$cpu" "$effective" >> "$trial_dir/irq-map.txt"
    done
fi

if [[ $stop_irqbalance == 0 ]]; then
    if (( ! irqbalance_available )); then
        echo "irqbalance is not installed on the victim" >&2
        exit 1
    fi
    irqbalance_changed=1
    # irqbalance rebalances every 10 s. The restart and the wait let it place the IRQs of the
    # configured channels before the attack.
    sudo systemctl restart irqbalance
    sleep 12
    if ! systemctl is-active --quiet irqbalance; then
        echo "irqbalance did not stay active on the victim" >&2
        exit 1
    fi
fi

{
    printf 'experiment_interface=%s\n' "$iface"
    printf 'configured_queue_count=%s\n' "$queue_count"
    printf 'irqbalance_stopped=%s\n' "$stop_irqbalance"
    printf 'irqbalance_active=%s\n' "$(systemctl is-active irqbalance 2>/dev/null || true)"
    printf 'rps_disabled=%s\n' "$disable_rps"
    sudo ethtool -l "$iface"
    sudo ethtool -x "$iface"
    test ! -f "$trial_dir/irq-map.txt" || cat "$trial_dir/irq-map.txt"
} > "$trial_dir/network-setup.txt"

printf '%s\n' "$iface"
