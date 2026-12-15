#!/usr/bin/env bash

find_experiment_interface() {
    local address=$1
    local iface

    # awk reads all input, because an early exit can kill ip with SIGPIPE, which pipefail reports
    iface=$(
        ip -o -4 addr show |
            awk -v ip="$address" '{
                split($4, candidate, "/")
                if (candidate[1] == ip && !found) {print $2; found = 1}
            }'
    )
    iface=${iface%%@*}
    test -n "$iface"
    printf '%s\n' "$iface"
}

# Refuses an experiment interface that also carries SSH control or a default route
require_isolated_experiment_interface() {
    local iface=$1
    local ssh_connection=${SSH_CONNECTION:-}
    local client_address=${ssh_connection%% *}
    local control_route control_iface

    if [[ -z $client_address || $client_address == "$ssh_connection" ]]; then
        echo "cannot identify the SSH control peer" >&2
        return 1
    fi

    control_route=$(ip -o -4 route get "$client_address")
    control_iface=$(awk '{for (i = 1; i < NF; i++) if ($i == "dev") {print $(i + 1); exit}}' \
        <<< "$control_route")
    if [[ -z $control_iface || $iface == "$control_iface" ]]; then
        echo "experiment interface matches or cannot be separated from SSH control" >&2
        return 1
    fi

    # Policy-routing tables can also carry a default route through this NIC
    if ip -o -4 route show table all default |
            awk -v iface="$iface" '{for (i = 1; i < NF; i++)
                if ($i == "dev" && $(i + 1) == iface) found = 1} END {exit found}'; then
        return 0
    fi
    echo "experiment interface is also a default-route interface" >&2
    return 1
}
