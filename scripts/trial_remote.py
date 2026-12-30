#!/usr/bin/env python3
"""SSH transport and remote setup shared by experiment controllers."""

import hashlib
import ipaddress
import json
import shlex
import subprocess
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
NO_KEY_HELPERS = [
    "attacker/trafficgen/no_key.py",
    *sorted(
        path.relative_to(REPOSITORY_ROOT).as_posix()
        for path in (REPOSITORY_ROOT / "attacker/trafficgen/no_key_attack").glob("*.py")
    ),
]
REMOTE_HELPERS = [
    "scripts/limiter_capacity.py",
    "scripts/trial_remote.py",
    "scripts/remote/common.sh",
    "scripts/remote/prepare_victim.sh",
    "scripts/remote/prepare_attacker.sh",
    "scripts/remote/netem_experiment.sh",
    "scripts/remote/attach_limiter.sh",
    "scripts/remote/echo_endpoint.sh",
    "scripts/remote/sender_aliases.sh",
    "scripts/remote/run_traffic.sh",
    "scripts/remote/run_timing.sh",
    "scripts/remote/run_replay.sh",
    "scripts/remote/background_load.sh",
    "scripts/remote/cpu_idle.sh",
    "scripts/remote/timing_snapshot.py",
    "scripts/remote/stop_trial_senders.sh",
    "scripts/remote/run_live_contention.sh",
    "scripts/remote/capture_live_snapshot.py",
    "scripts/remote/capture_evidence.py",
    "scripts/remote/capture_evidence.sh",
    "scripts/remote/detach_limiter.sh",
    "scripts/remote/preflight.py",
    "victim/ratelimit/echo_endpoint.py",
    "victim/ratelimit/sender_validation.py",
    "victim/ratelimit/sender_validation_experiment.py",
    "victim/ratelimit/ratelimit_bench.c",
    "victim/ratelimit/verify_timing.py",
    "attacker/trafficgen/analyze_timing.py",
    *NO_KEY_HELPERS,
]
# Each emulation point is one netem instance: the node that carries it and the direction of that
# node's experiment NIC it delays. Ingress delay uses an IFB device.
NETEM_POINTS = {
    "victim": ("victim", "egress"),
    "attacker": ("attacker", "egress"),
    "attacker_ingress": ("attacker", "ingress"),
}
# Time for chaff still in flight to reach the victim's blackholes, on top of any emulated delay
ROUTE_DRAIN_SECONDS = 1.0


class TrialError(RuntimeError):
    pass


def shell_join(arguments):
    return " ".join(shlex.quote(str(argument)) for argument in arguments)


def text_sha256(path):
    content = path.read_bytes().replace(b"\r\n", b"\n")
    return hashlib.sha256(content).hexdigest()


class RemoteController:
    def __init__(self, victim, attacker, settings, log_path):
        self.hosts = {"victim": victim, "attacker": attacker}
        self.settings = settings
        self.log_path = log_path

    def log(self, text):
        with self.log_path.open("a", encoding="utf-8") as output:
            output.write(text)
            if not text.endswith("\n"):
                output.write("\n")

    def local(self, command, label, *, check=True, timeout=None):
        self.log(f"\n## {label}\n$ {shell_join(command)}")
        result = subprocess.run(
            command,
            check=False,
            text=True,
            capture_output=True,
            timeout=timeout or self.settings["command_timeout_seconds"],
        )
        self.log(result.stdout)
        self.log(result.stderr)
        if check and result.returncode:
            raise TrialError(
                f"{label} failed with exit status {result.returncode}: "
                f"{result.stderr.strip()[-500:]}"
            )
        return result

    def remote(self, role, script, label, *, check=True, timeout=None):
        command = ["ssh", *self.settings["ssh_options"], self.hosts[role], "bash", "-se"]
        self.log(f"\n## {label} on {role} ({self.hosts[role]})\n{script.rstrip()}")
        payload = ("set -euo pipefail\n" + script).encode("utf-8")
        completed = subprocess.run(
            command,
            check=False,
            input=payload,
            capture_output=True,
            timeout=timeout or self.settings["command_timeout_seconds"],
        )
        result = subprocess.CompletedProcess(
            completed.args,
            completed.returncode,
            completed.stdout.decode("utf-8", errors="replace"),
            completed.stderr.decode("utf-8", errors="replace"),
        )
        self.log(result.stdout)
        self.log(result.stderr)
        if check and result.returncode:
            raise TrialError(
                f"{label} on {role} failed with exit status "
                f"{result.returncode}: {result.stderr.strip()[-500:]}"
            )
        return result

    def remote_command(self, role, arguments, label, *, check=True, timeout=None):
        return self.remote(role, shell_join(arguments) + "\n", label, check=check, timeout=timeout)

    def download(self, role, remote_path, local_path, label):
        command = [
            "scp",
            *self.settings["ssh_options"],
            f"{self.hosts[role]}:{remote_path}",
            str(local_path),
        ]
        return self.local(command, label)

    def upload(self, role, local_path, remote_path, label):
        command = [
            "scp",
            *self.settings["ssh_options"],
            str(local_path),
            f"{self.hosts[role]}:{remote_path}",
        ]
        return self.local(command, label)


def remote_preflight(controller, role):
    repo = controller.settings["remote_repository"]
    command = [
        "python3",
        f"{repo}/scripts/remote/preflight.py",
        "--repository",
        repo,
    ]
    for option, enabled in (
        ("--require-setup-ready", controller.settings["require_setup_ready"]),
        ("--build", controller.settings["build"]),
        ("--run-tests", controller.settings["run_tests"]),
    ):
        if enabled:
            command.append(option)

    result = controller.remote_command(role, command, "preflight")
    try:
        return json.loads(result.stdout.strip().splitlines()[-1])
    except (IndexError, json.JSONDecodeError) as error:
        raise TrialError(f"could not parse {role} preflight output: {error}") from error


def verify_remote_sync(controller):
    victim = remote_preflight(controller, "victim")
    attacker = remote_preflight(controller, "attacker")

    if controller.settings["require_clean"] and (victim["dirty"] or attacker["dirty"]):
        raise TrialError("remote repository has working-tree changes")
    if controller.settings["require_same_commit"] and victim["commit"] != attacker["commit"]:
        raise TrialError("victim and attacker repository commits differ")
    if victim["sha256"] != attacker["sha256"]:
        raise TrialError("victim and attacker binaries/scripts differ")

    local_files = ["victim/ratelimit/verify_attack.py", *REMOTE_HELPERS]
    for relative in local_files:
        local_hash = text_sha256(REPOSITORY_ROOT / relative)
        if victim["sha256"].get(relative) != local_hash:
            raise TrialError(f"controller and remote implementation differ: {relative}")

    return victim["commit"], victim["sha256"], victim["possible_cpus"]


def prepare_nodes(controller, settings, remote_dir, install_blackholes=True):
    repo = controller.settings["remote_repository"]
    network = settings["network"]
    affinity = network["irq_affinity"]
    expected_nic = network.get("expected_nic", {})

    victim_command = [
        "bash",
        f"{repo}/scripts/remote/prepare_victim.sh",
        remote_dir,
        network["victim_experiment_ip"],
        network["queue_count"],
        int(network["stop_irqbalance"]),
        int(network["disable_rps"]),
        int(affinity["enabled"]),
        affinity.get("match_mode", "name"),
        affinity["name_pattern"],
        ",".join(map(str, affinity["cpus"])),
        expected_nic.get("driver", ""),
        expected_nic.get("model", ""),
        expected_nic.get("link_speed_mbps", ""),
    ]

    attacker_command = [
        "bash",
        f"{repo}/scripts/remote/prepare_attacker.sh",
        remote_dir,
        network["attacker_experiment_ip"],
        network["victim_experiment_ip"],
    ]

    controller.remote_command("victim", victim_command, "prepare victim network")
    controller.remote_command("attacker", attacker_command, "prepare attacker network")
    if install_blackholes:
        for route in network["blackhole_routes"]:
            controller.remote_command(
                "victim",
                ["sudo", "ip", "route", "replace", "blackhole", route],
                "blackhole reply route",
            )


def victim_routes(controller, description):
    """Return every non-default IPv4 route of the victim with its parsed destination."""
    result = controller.remote_command(
        "victim", ["ip", "-j", "-4", "route", "show", "table", "all"], description
    )
    try:
        rows = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise TrialError("could not decode the victim routing table") from error

    routes = []
    for row in rows:
        destination = row.get("dst")
        if not destination or destination == "default":
            continue

        # iproute2 prints host routes without "/32"
        try:
            routes.append((row, ipaddress.ip_network(destination, strict=False)))
        except ValueError as error:
            raise TrialError(f"invalid route returned by victim: {destination}") from error
    return routes


def check_victim_routes(controller, routes):
    """Refuse to replace an existing route or to install a blackhole that one would override."""
    planned = [ipaddress.ip_network(route) for route in routes]
    for row, existing in victim_routes(controller, "check victim routes"):
        if any(existing.subnet_of(route) for route in planned):
            raise TrialError(f"pre-existing victim route inside planned blackhole: {row['dst']}")


def require_victim_blackholes(controller, routes):
    """Verify the installed blackholes and reject more specific forwarding routes inside them."""
    planned = [ipaddress.ip_network(route) for route in routes]
    existing = victim_routes(controller, "verify victim blackhole routes")
    for route in planned:
        if not any(row.get("type") == "blackhole" and found == route for row, found in existing):
            raise TrialError(f"missing victim blackhole route: {route}")

    for row, found in existing:
        if row.get("type") != "blackhole" and any(found.subnet_of(route) for route in planned):
            raise TrialError(f"forwarding route overrides a victim blackhole: {row['dst']}")


def configured_netem_points(settings):
    """Return the configured emulation points in start order."""
    netem = settings["network"].get("netem", {})
    return [point for point in NETEM_POINTS if point in netem]


def control_netem(controller, settings, remote_dir, point, action, *, check=True):
    role, direction = NETEM_POINTS[point]
    repo = controller.settings["remote_repository"]
    command = [
        "bash",
        f"{repo}/scripts/remote/netem_experiment.sh",
        action,
        remote_dir,
        settings["network"][f"{role}_experiment_ip"],
        direction,
    ]
    if action == "start":
        netem = settings["network"]["netem"][point]
        command += [netem["delay_ms"], netem["jitter_us"], netem["limit_packets"]]
    return controller.remote_command(
        role, command, f"{action} {direction} experiment netem", check=check
    )


def require_no_leftover_netem(controller, settings, remote_dir):
    """Refuse to start on an experiment NIC that still carries an emulated delay."""
    repo = controller.settings["remote_repository"]
    for role in ("victim", "attacker"):
        controller.remote_command(
            role,
            [
                "bash",
                f"{repo}/scripts/remote/netem_experiment.sh",
                "check",
                remote_dir,
                settings["network"][f"{role}_experiment_ip"],
            ],
            "check experiment qdisc",
        )


def route_drain_seconds(settings):
    """Return how long delayed chaff can still reach the victim after its senders stopped."""
    netem = settings["network"].get("netem", {})
    longest_delay_ms = max((options["delay_ms"] for options in netem.values()), default=0)
    return ROUTE_DRAIN_SECONDS + longest_delay_ms / 1000


def stop_trial_senders(controller, remote_dir):
    """Stop attacker senders that outlived an interrupted or timed-out SSH command."""
    repo = controller.settings["remote_repository"]
    return controller.remote_command(
        "attacker",
        ["bash", f"{repo}/scripts/remote/stop_trial_senders.sh", remote_dir],
        "stop leftover trial senders",
        check=False,
    )


def remove_victim_routes(controller, routes):
    """Remove only blackhole routes created for the trial."""
    errors = []
    for route in routes:
        quoted = shell_join([route])
        script = (
            f"line=$(ip -o route show exact {quoted}); "
            f"if [[ $line == blackhole\\ * ]]; then sudo ip route del blackhole {quoted}; "
            "elif [[ -n $line ]]; then exit 1; fi\n"
        )
        try:
            result = controller.remote("victim", script, f"remove route {route}", check=False)
            if result.returncode:
                errors.append(f"remove route {route} exited with {result.returncode}")
        except (OSError, TrialError, subprocess.SubprocessError) as error:
            errors.append(f"remove route {route}: {error}")
    return errors


def attach_and_export(controller, settings, trial_id, remote_dir, max_entries):
    repo = controller.settings["remote_repository"]
    network = settings["network"]
    limiter = settings["limiter"]
    rss = settings["rss"]
    command = [
        "bash",
        f"{repo}/scripts/remote/attach_limiter.sh",
        repo,
        remote_dir,
        network["victim_experiment_ip"],
        network["queue_count"],
        limiter["rate_pps"],
        limiter["burst"],
        max_entries,
        limiter["key"],
        limiter["map_mode"],
        limiter["target_source"],
        trial_id,
        rss["input_transform"],
        int(rss["apply_equal"]),
        int(limiter.get("validate_senders", False)),
        settings["traffic"]["destination_port"],
        limiter.get("validation_pps", 100),
        limiter.get("validation_burst", 20),
        limiter.get("protpen_table_buckets", 0),
        limiter.get("protpen_table_ways", 4),
        "" if limiter.get("protpen_table_seed") is None else limiter["protpen_table_seed"],
        limiter.get("sketch_rows", 0),
        limiter.get("sketch_columns", 4096),
        "" if limiter.get("sketch_seed") is None else limiter["sketch_seed"],
        limiter.get("program_variant", "sketch" if limiter.get("sketch_rows") else "table"),
        int(settings.get("timing", {}).get("attach_limiter", True)),
        rss.get("key_seed", ""),
    ]
    controller.remote_command("victim", command, "attach limiter and export RSS")


def configure_sender_aliases(controller, network, action):
    repo = controller.settings["remote_repository"]
    command = [
        "bash",
        f"{repo}/scripts/remote/sender_aliases.sh",
        action,
        network["attacker_experiment_ip"],
        *network["reply_capable_sources"],
    ]
    return controller.remote_command(
        "attacker", command, f"{action} sender aliases", check=action == "add"
    )


def capture_evidence(controller, settings, remote_dir):
    repo = controller.settings["remote_repository"]
    victim_ip = settings["network"]["victim_experiment_ip"]
    # Timing trials have no verification section and capture without a drain
    drain = settings.get("verification", {}).get("drain_seconds", 0)
    command = [
        "bash",
        f"{repo}/scripts/remote/capture_evidence.sh",
        repo,
        victim_ip,
        remote_dir,
        drain,
    ]
    controller.remote_command("victim", command, "capture victim evidence")


def capture_live_snapshot(controller, role, address, output, with_xdp=False):
    repo = controller.settings["remote_repository"]
    command = [
        "sudo",
        "python3",
        f"{repo}/scripts/remote/capture_live_snapshot.py",
        "--address",
        address,
        "--output",
        output,
    ]
    if with_xdp:
        command.extend(("--repository", repo))
    controller.remote_command(role, command, f"capture {role} live snapshot")


def detach(controller, settings, trial_id=None):
    repo = controller.settings["remote_repository"]
    victim_ip = settings["network"]["victim_experiment_ip"]
    command = [
        "bash",
        f"{repo}/scripts/remote/detach_limiter.sh",
        repo,
        victim_ip,
    ]
    if trial_id is not None:
        command.append(trial_id)
    return controller.remote_command("victim", command, "detach limiter", check=False)


def cleanup_remote_trial(controller, remote_dir):
    root = controller.settings["remote_trial_root"].rstrip("/")
    root_name = root[len("/tmp/") :] if root.startswith("/tmp/") else ""
    if (
        not root_name
        or not root_name[0].isalnum()
        or "/" in root_name
        or any(not (character.isalnum() or character in "._-") for character in root_name)
    ):
        raise TrialError(f"refusing to use unsafe remote trial root: {root}")
    prefix = root + "/"
    if not remote_dir.startswith(prefix) or not remote_dir[len(prefix) :].isdigit():
        raise TrialError(f"refusing to remove unexpected remote trial path: {remote_dir}")
    for role in ("victim", "attacker"):
        try:
            controller.remote_command(
                role,
                ["rm", "-rf", "--", remote_dir],
                "remove completed trial files",
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as error:
            controller.log(f"remote cleanup failed on {role}: {error}")


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")
