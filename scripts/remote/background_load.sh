#!/usr/bin/env bash
# Send background load to the victim while a timing run measures. The sender
# runs on its own for a fixed packet count, so its summary accounts for every
# packet the victim receives from it.
set -euo pipefail

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$script_dir/common.sh"

action=${1:-}
trial_dir=${2:-}
pid_file=$trial_dir/background.pid
summary=$trial_dir/background.json
log_file=$trial_dir/background.log

if [[ ! $trial_dir =~ ^/tmp/[A-Za-z0-9][A-Za-z0-9._-]*/[0-9]+$ ]]; then
    printf 'unexpected trial directory: %s\n' "$trial_dir" >&2
    exit 2
fi

sender_running() {
    local pid command
    pid=$(cat "$pid_file")
    [[ $pid =~ ^[0-9]+$ && -r /proc/$pid/cmdline ]] || return 1
    command=$(tr '\0' ' ' 2>/dev/null < "/proc/$pid/cmdline") || return 1
    [[ $command == *trafficgen* && $command == *"$summary"* ]]
}

start() {
    local repo=$1 address=$2 destination=$3 rss_file=$4 sources=$5 packets=$6 rate_pps=$7
    local destination_port=$8 packet_size=$9
    local iface
    if [[ -e $pid_file ]]; then
        echo "background load of this trial was already started" >&2
        exit 1
    fi
    iface=$(find_experiment_interface "$address")
    require_isolated_experiment_interface "$iface"
    cd "$repo/attacker/trafficgen"
    # Round-robin over the sources keeps each one far below the limiter's rate
    nohup sudo sh -c '
        pid_file=$1
        shift
        printf "%s\n" "$$" > "$pid_file"
        exec "$@"
    ' sh "$pid_file" ./trafficgen \
        --interface "$iface" \
        --profile collateral \
        --dst "$destination" \
        --src "$address" \
        --key source \
        --proto udp \
        --keys "$sources" \
        --pkts-per-key "$packets" \
        --packet-size "$packet_size" \
        --rate "$rate_pps" \
        --rss-file "$rss_file" \
        --dport "$destination_port" \
        --interleave \
        --summary "$summary" \
        > "$log_file" 2>&1 &
    for _ in {1..50}; do
        [[ -s $pid_file ]] && sender_running && return 0
        sleep 0.1
    done
    cat "$log_file" >&2 || true
    echo "background sender did not start" >&2
    exit 1
}

finish() {
    local timeout_seconds=$1
    [[ $timeout_seconds =~ ^[0-9]+$ ]] || exit 2
    if [[ ! -s $pid_file ]]; then
        echo "background load was not started" >&2
        exit 1
    fi
    # A sender that already ended did not cover the whole timing run
    if ! sender_running; then
        cat "$log_file" >&2 || true
        echo "background load ended before the timing run finished" >&2
        exit 1
    fi
    for (( i = 0; i < timeout_seconds * 10; i++ )); do
        sender_running || break
        sleep 0.1
    done
    if sender_running; then
        echo "background sender is still running after ${timeout_seconds} s" >&2
        exit 1
    fi
    if [[ ! -s $summary ]]; then
        cat "$log_file" >&2 || true
        echo "background sender failed" >&2
        exit 1
    fi
}

case $action in
    start)
        (( $# == 11 )) || exit 2
        start "${@:3}"
        ;;
    finish)
        (( $# == 3 )) || exit 2
        finish "$3"
        ;;
    *)
        echo "usage: $0 start TRIAL_DIR REPO ADDRESS DESTINATION RSS_FILE SOURCES" \
            "PACKETS_PER_SOURCE RATE_PPS DESTINATION_PORT PACKET_SIZE" >&2
        echo "       $0 finish TRIAL_DIR TIMEOUT_SECONDS" >&2
        exit 2
        ;;
esac
