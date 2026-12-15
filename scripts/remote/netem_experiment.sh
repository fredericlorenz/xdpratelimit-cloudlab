#!/usr/bin/env bash
set -euo pipefail

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$script_dir/common.sh"

# Egress delay is a netem root qdisc on the experiment NIC. Ingress delay
# redirects every packet the NIC receives through an IFB device whose root is
# netem, so one node can emulate both path directions without touching the peer.
ifb_device=ifb-xdp-emu

action=$1
trial_dir=$2
experiment_address=$3
direction=${4:-}
delay_ms=${5:-}
jitter_us=${6:-}
limit_packets=${7:-}

iface=$(find_experiment_interface "$experiment_address")
require_isolated_experiment_interface "$iface"

# awk reads all input, because an early exit can kill tc with SIGPIPE on many-queue NICs
root_kind=$(tc qdisc show dev "$iface" |
    awk '$1 == "qdisc" && $4 == "root" && !found {print $2; found = 1}')
# Both an ingress and a clsact qdisc occupy the ffff: ingress hook
ingress_kind=$(tc qdisc show dev "$iface" |
    awk '$1 == "qdisc" && $3 == "ffff:" && !found {print $2; found = 1}')

ifb_present() {
    ip link show dev "$ifb_device" >/dev/null 2>&1
}

netem_options() {
    local options=(limit "$limit_packets" delay "${delay_ms}ms")
    if [[ $jitter_us != 0 ]]; then
        options+=("${jitter_us}us" distribution normal)
    fi
    printf '%s\n' "${options[@]}"
}

require_owned_interface() {
    local recorded_iface
    recorded_iface=$(cat "$1")
    if [[ $recorded_iface != "$iface" ]]; then
        echo "refusing to restore a qdisc on changed interface $iface" >&2
        exit 1
    fi
}

start_egress() {
    local state_file=$trial_dir/netem-egress-interface
    local options
    if [[ -e $state_file || $root_kind != mq ]]; then
        echo "expected an untouched mq qdisc on $iface" >&2
        exit 1
    fi
    install -d -m 0700 "$trial_dir"
    # Record ownership before the change so an interrupted start is still restored
    printf '%s\n' "$iface" > "$state_file"
    mapfile -t options < <(netem_options)
    sudo tc qdisc replace dev "$iface" root netem "${options[@]}"
    tc qdisc show dev "$iface"
}

stop_egress() {
    local state_file=$trial_dir/netem-egress-interface
    [[ -e $state_file ]] || return 0
    require_owned_interface "$state_file"
    case $root_kind in
        netem)
            # Drop and backlog counters show whether the emulator lost packets
            tc -s qdisc show dev "$iface"
            sudo tc qdisc replace dev "$iface" root mq
            ;;
        mq)
            # The start step was interrupted before it changed the qdisc
            ;;
        *)
            echo "refusing to restore a changed qdisc on $iface" >&2
            exit 1
            ;;
    esac
    rm -- "$state_file"
}

start_ingress() {
    local state_file=$trial_dir/netem-ingress-interface
    local options
    if [[ -e $state_file || -n $ingress_kind ]] || ifb_present; then
        echo "expected no ingress qdisc on $iface and no $ifb_device device" >&2
        exit 1
    fi
    install -d -m 0700 "$trial_dir"
    printf '%s\n' "$iface" > "$state_file"
    # numifbs=0 stops a first module load from adding unused ifb0 and ifb1
    sudo modprobe ifb numifbs=0
    sudo ip link add name "$ifb_device" type ifb
    mapfile -t options < <(netem_options)
    sudo tc qdisc replace dev "$ifb_device" root netem "${options[@]}"
    sudo ip link set dev "$ifb_device" up
    sudo tc qdisc add dev "$iface" handle ffff: ingress
    sudo tc filter add dev "$iface" parent ffff: protocol all prio 1 matchall \
        action mirred egress redirect dev "$ifb_device"
    tc qdisc show dev "$iface"
    tc qdisc show dev "$ifb_device"
    tc filter show dev "$iface" parent ffff:
}

stop_ingress() {
    local state_file=$trial_dir/netem-ingress-interface
    [[ -e $state_file ]] || return 0
    require_owned_interface "$state_file"
    case $ingress_kind in
        ingress)
            # Remove the redirect first so no packet is sent to a missing device
            sudo tc qdisc del dev "$iface" ingress
            ;;
        "")
            # The start step was interrupted before it attached the redirect
            ;;
        *)
            echo "refusing to remove a changed ingress qdisc on $iface" >&2
            exit 1
            ;;
    esac
    if ifb_present; then
        # Drop and backlog counters show whether the emulator lost packets
        tc -s qdisc show dev "$ifb_device"
        sudo ip link del dev "$ifb_device"
    fi
    rm -- "$state_file"
}

case $action in
    check)
        # A delay left by an earlier uncleaned trial would silently change this one
        if [[ $root_kind == netem ]]; then
            echo "leftover netem root qdisc on $iface; restore it before a new trial" >&2
            exit 1
        fi
        if [[ -n $ingress_kind ]] || ifb_present; then
            echo "leftover ingress qdisc on $iface or $ifb_device device;" \
                "remove it before a new trial" >&2
            exit 1
        fi
        ;;
    start)
        [[ $direction =~ ^(egress|ingress)$ && $delay_ms =~ ^[0-9]+$ &&
            $jitter_us =~ ^[0-9]+$ && $limit_packets =~ ^[1-9][0-9]*$ ]] || exit 2
        "start_$direction"
        ;;
    stop)
        [[ $direction =~ ^(egress|ingress)$ ]] || exit 2
        "stop_$direction"
        ;;
    *)
        echo "usage: $0 check TRIAL_DIR EXPERIMENT_IP" >&2
        echo "       $0 start TRIAL_DIR EXPERIMENT_IP egress|ingress" \
            "DELAY_MS JITTER_US LIMIT_PACKETS" >&2
        echo "       $0 stop TRIAL_DIR EXPERIMENT_IP egress|ingress" >&2
        exit 2
        ;;
esac
