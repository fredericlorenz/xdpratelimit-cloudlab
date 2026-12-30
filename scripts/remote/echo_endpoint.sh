#!/usr/bin/env bash
set -euo pipefail

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$script_dir/common.sh"

action=$1
repo=$2
trial_dir=$3
address=$4
port=$5
admission_pin=${6:-}
lifetime_seconds=${7:-}
receive_buffer=${8:-}
pid_file=$trial_dir/echo-endpoint.pid
ready_file=$trial_dir/echo-endpoint.ready
log_file=$trial_dir/echo-endpoint.log

stop_echo() {
    [[ -f $pid_file ]] || return 0
    pid=$(cat "$pid_file")
    if [[ $pid =~ ^[0-9]+$ && -r /proc/$pid/cmdline ]]; then
        command=$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null || true)
        if [[ -z $command ]]; then
            :
        elif [[ $command == *echo_endpoint.py* && $command == *"$ready_file"* ]]; then
            sudo kill "$pid" 2>/dev/null || true
            for _ in {1..50}; do
                sudo kill -0 "$pid" 2>/dev/null || break
                sleep 0.1
            done
            if sudo kill -0 "$pid" 2>/dev/null; then
                sudo kill -KILL "$pid" 2>/dev/null || true
            fi
        else
            printf 'refusing to stop unrelated process %s: %s\n' "$pid" "$command" >&2
            return 1
        fi
    fi
    rm -f "$pid_file" "$ready_file"
}

case $action in
    start)
        mkdir -p "$trial_dir"
        stop_echo
        iface=$(find_experiment_interface "$address")
        require_isolated_experiment_interface "$iface"
        admission_args=()
        if [[ -n $admission_pin ]]; then
            admission_args=(--admission-pin "$admission_pin")
            if [[ -n $lifetime_seconds ]]; then
                admission_args+=(--validation-lifetime-seconds "$lifetime_seconds")
            fi
        fi
        if [[ -n $receive_buffer ]]; then
            admission_args+=(--receive-buffer "$receive_buffer")
        fi
        nohup sudo sh -c '
            pid_file=$1
            shift
            printf "%s\n" "$$" > "$pid_file"
            exec "$@"
        ' sh "$pid_file" python3 "$repo/victim/ratelimit/echo_endpoint.py" \
            --bind "$address" \
            --port "$port" \
            --interface "$iface" \
            --ready-file "$ready_file" \
            "${admission_args[@]}" \
            >"$log_file" 2>&1 &
        for _ in {1..50}; do
            [[ -s $ready_file ]] && break
            if [[ -s $pid_file ]]; then
                pid=$(cat "$pid_file")
                sudo kill -0 "$pid" 2>/dev/null || break
            fi
            sleep 0.1
        done
        if [[ ! -s $ready_file ]]; then
            cat "$log_file" >&2 || true
            stop_echo
            echo "echo endpoint did not become ready" >&2
            exit 1
        fi
        ;;
    stop)
        stop_echo
        ;;
    *)
        echo "usage: $0 start|stop REPO TRIAL_DIR ADDRESS PORT [ADMISSION_PIN [LIFETIME_SECONDS [RECEIVE_BUFFER]]]" >&2
        exit 2
        ;;
esac
