#!/usr/bin/env bash
# Disable cpuidle states on the victim's receive CPUs for one trial and restore
# them afterwards. Every start first refuses a state that is already disabled,
# because a setting left by an uncleaned trial would silently change this one.
set -euo pipefail

action=${1:-}
trial_dir=${2:-}
cpus=${3:-}
shift $(( $# < 3 ? $# : 3 ))
states=("$@")
saved=$trial_dir/cpuidle-saved.txt

if [[ ! $trial_dir =~ ^/tmp/[A-Za-z0-9][A-Za-z0-9._-]*/[0-9]+$ ||
        ! $cpus =~ ^[0-9]+(,[0-9]+)*$ ]]; then
    echo "usage: $0 start|stop TRIAL_DIR CPU[,CPU...] [STATE...]" >&2
    exit 2
fi
for state in "${states[@]}"; do
    [[ $state =~ ^[A-Za-z0-9_-]{1,32}$ ]] || { echo "invalid idle state: $state" >&2; exit 2; }
done

state_dirs() {
    local cpu dir
    for cpu in ${cpus//,/ }; do
        for dir in /sys/devices/system/cpu/cpu"$cpu"/cpuidle/state*; do
            [[ -d $dir ]] && printf '%s\n' "$dir"
        done
    done
}

start() {
    local cpu dir name found
    local targets=()
    if [[ -e $saved ]]; then
        echo "idle states of this trial are already changed" >&2
        exit 1
    fi
    while read -r dir; do
        if [[ $(cat "$dir/disable") != 0 ]]; then
            echo "idle state $(cat "$dir/name") is already disabled in $dir; restore it" >&2
            exit 1
        fi
    done < <(state_dirs)

    # Resolve every state on every CPU before changing any of them
    for cpu in ${cpus//,/ }; do
        for name in "${states[@]}"; do
            found=
            for dir in /sys/devices/system/cpu/cpu"$cpu"/cpuidle/state*; do
                if [[ -d $dir && $(cat "$dir/name") == "$name" ]]; then
                    found=$dir
                fi
            done
            if [[ -z $found ]]; then
                echo "CPU $cpu has no idle state named $name" >&2
                exit 1
            fi
            targets+=("$found")
        done
    done
    (( ${#targets[@]} )) || return 0

    install -d -m 0700 "$trial_dir"
    # Record ownership before the change so an interrupted start is still restored
    printf '%s 0\n' "${targets[@]}" > "$saved"
    for dir in "${targets[@]}"; do
        echo 1 | sudo tee "$dir/disable" > /dev/null
    done
}

stop() {
    local dir value
    [[ -e $saved ]] || return 0
    while read -r dir value; do
        if [[ ! $dir =~ ^/sys/devices/system/cpu/cpu[0-9]+/cpuidle/state[0-9]+$ ||
                ! $value =~ ^[01]$ ]]; then
            echo "refusing to restore an unexpected idle setting: $dir $value" >&2
            exit 1
        fi
        echo "$value" | sudo tee "$dir/disable" > /dev/null
    done < "$saved"
    rm -- "$saved"
}

case $action in
    start | stop) "$action" ;;
    *)
        echo "usage: $0 start|stop TRIAL_DIR CPU[,CPU...] [STATE...]" >&2
        exit 2
        ;;
esac
