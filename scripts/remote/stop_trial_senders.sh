#!/usr/bin/env bash
# Stop attacker senders left behind when the controller's SSH command was
# interrupted or timed out. Without a terminal, sshd does not signal the remote
# command, so a sender can outlive its controller and must be stopped before
# the victim's blackhole routes are removed.
set -euo pipefail

trial_dir=${1:-}
if [[ ! $trial_dir =~ ^/tmp/[A-Za-z0-9][A-Za-z0-9._-]*/[0-9]+$ ]]; then
    printf 'unexpected trial directory: %s\n' "$trial_dir" >&2
    exit 2
fi

find_senders() {
    local proc pid argv0 command
    for proc in /proc/[0-9]*; do
        pid=${proc#/proc/}
        argv0=
        IFS= read -r -d '' argv0 2>/dev/null < "$proc/cmdline" || [[ -n $argv0 ]] || continue
        # Senders and their privilege or time-limit wrappers, never a shell
        case ${argv0##*/} in
            trafficgen | sudo | timeout | python3 | python3.* | python) ;;
            *) continue ;;
        esac
        command=$(tr '\0' ' ' 2>/dev/null < "$proc/cmdline") || continue
        # Every sender reads or writes a file inside its trial directory
        [[ $command == *"$trial_dir/"* ]] || continue
        [[ $command == *trafficgen* || $command == *no_key.py* ]] || continue
        printf '%s\n' "$pid"
    done
}

mapfile -t senders < <(find_senders)
if (( ${#senders[@]} == 0 )); then
    exit 0
fi

printf 'stopping leftover trial senders: %s\n' "${senders[*]}" >&2
sudo kill -TERM "${senders[@]}" 2>/dev/null || true
for _ in {1..50}; do
    mapfile -t senders < <(find_senders)
    (( ${#senders[@]} )) || exit 0
    sleep 0.1
done

sudo kill -KILL "${senders[@]}" 2>/dev/null || true
sleep 0.2
mapfile -t senders < <(find_senders)
if (( ${#senders[@]} )); then
    printf 'trial senders are still running: %s\n' "${senders[*]}" >&2
    exit 1
fi
