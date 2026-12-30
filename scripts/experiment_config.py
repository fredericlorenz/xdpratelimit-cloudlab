"""Load, validate and expand YAML experiment definitions."""

import copy
import ipaddress
import itertools
import math
import re

import yaml

from config_checks import (
    fail,
    require_bool,
    require_int,
    require_ipv4,
    require_mapping,
    require_string,
)
from experiment_config_protected_state import (
    PROTECTED_STATE_LIMITER_FIELDS,
    PROTECTED_STATE_MATRIX_NAME_KEYS,
    PROTECTED_STATE_OPTIONAL_FIELDS,
    PROTECTED_STATE_SECTIONS,
    validate_benchmark,
    validate_live_contention,
    validate_protected_state_limiter,
)
from experiment_config_replay import (
    REPLAY_MATRIX_NAME_KEYS,
    REPLAY_OPTIONAL_FIELDS,
    REPLAY_SECTIONS,
    validate_replay,
)
from experiment_config_sender_validation import (
    VALIDATION_LIMITER_FIELDS,
    VALIDATION_MATRIX_NAME_KEYS,
    VALIDATION_OPTIONAL_FIELDS,
    VALIDATION_SECTIONS,
    validate_sender_validation,
    validate_sender_validation_limiter,
)
from experiment_config_timing import (
    BACKGROUND_NETWORK,
    TIMING_MATRIX_NAME_KEYS,
    TIMING_OPTIONAL_FIELDS,
    TIMING_SECTIONS,
    background_routes,
    timing_sources,
    validate_timing,
)

MAP_MODES = {
    "shared-global",
    "shared-local",
    "percpu-global",
    "percpu-local",
    "hash-shared",
    "hash-percpu",
}
LOCAL_LRU_MODES = {"shared-local", "percpu-local"}
EXPECTATIONS = {"reset", "retained", "protected", "busy", "either", "missteered"}
TRANSFORMS = {"auto", "none", "symmetric-or-xor"}
RSS_KEYS = {"nic", "seeded"}
KEY_MODES = {"source", "flow"}
PROTOCOLS = {"udp", "tcp"}
CHAFF_MODES = {"steered", "random"}
IRQ_MATCH_MODES = {"name", "ordinal"}
ATTACK_TRAFFIC_FIELDS = ("warmup_packets", "retry_packets", "chaff")
# Optional attack phases with their defaults and limits. The sender draws prefill sources from
# the /16 that the victim blackholes for background sources.
ATTACK_PHASE_FIELDS = {
    "prefill_sources": (0, 0, BACKGROUND_NETWORK.num_addresses - 2),
    "prefill_packets_per_source": (1, 1, 1000),
    "during_packets": (0, 0, None),
    "cycles": (1, 1, None),
    "cycle_gap_ms": (0, 0, 3_600_000),
}
# The limiter audits at most this many target packets
TARGET_AUDIT_EVENTS = 256
# Generated chaff sources from 10.100.0.1 up to 10.255.255.255
MAX_SOURCE_KEYS = 10_223_615
DEFAULT_SOURCE_BASE = ipaddress.IPv4Address("10.100.0.0")
# The victim and attacker points delay that node's egress. attacker_ingress delays what the
# attacker receives, so emulation on the attacker alone can cover both path directions.
NETEM_POINTS = ("victim", "attacker", "attacker_ingress")
# netem's implicit 1000-packet queue silently tail-drops longer bursts
NETEM_DEFAULT_LIMIT_PACKETS = 100_000

MATRIX_NAME_KEYS = {
    "limiter.map_mode": "mode",
    "limiter.entries_per_lru": "lru-entries",
    "limiter.max_entries": "max-entries",
    "traffic.chaff": "chaff",
    "traffic.rate_pps": "tx-rate",
    "traffic.flow_seed": "seed",
    "traffic.chaff_seed": "seed",
    "traffic.target_queue": "target-queue",
    "traffic.prefill_sources": "prefill",
    "traffic.prefill_packets_per_source": "prefill-packets",
    "traffic.during_packets": "during",
    "traffic.cycles": "cycles",
    "traffic.cycle_gap_ms": "gap",
    **VALIDATION_MATRIX_NAME_KEYS,
    **PROTECTED_STATE_MATRIX_NAME_KEYS,
    **TIMING_MATRIX_NAME_KEYS,
    **REPLAY_MATRIX_NAME_KEYS,
}

CONTROLLER_DEFAULTS = {
    "remote_repository": "/local/repository",
    "remote_trial_root": "/tmp/xdp-rss-trials",
    "results_directory": "results",
    "ssh_options": ["-o", "BatchMode=yes", "-o", "ConnectTimeout=10"],
    "command_timeout_seconds": 180,
    "require_clean": True,
    "require_same_commit": True,
    "require_setup_ready": True,
    "build": True,
    "run_tests": True,
    "continue_on_failure": False,
}

ALLOWED_SECTIONS = {
    "network": {
        "victim_experiment_ip",
        "attacker_experiment_ip",
        "queue_count",
        "stop_irqbalance",
        "disable_rps",
        "blackhole_routes",
        "irq_affinity",
        "expected_nic",
        "reply_capable_sources",
        "netem",
    },
    "rss": {"input_transform", "apply_equal", "key"},
    "limiter": {
        "rate_pps",
        "burst",
        "entries_per_lru",
        "max_entries",
        "key",
        "map_mode",
        "target_source",
    }
    | VALIDATION_LIMITER_FIELDS
    | PROTECTED_STATE_LIMITER_FIELDS,
    "traffic": {
        "destination",
        "source",
        "key",
        "protocol",
        "target_queue",
        "keys",
        "packets_per_key",
        "rate_pps",
        "source_port",
        "destination_port",
        "warmup_packets",
        "retry_packets",
        "deadline_ms",
        "chaff",
        "chaff_seed",
        "interleave",
        *ATTACK_PHASE_FIELDS,
        "prediction_transform",
        "dry_run_first",
        "echo_endpoint",
        "flow_seed",
        "packet_size",
    },
    "verification": {"expect", "drain_seconds", "map_memory_budget_bytes"},
    "cleanup": {"detach"},
    **VALIDATION_SECTIONS,
    **PROTECTED_STATE_SECTIONS,
    **TIMING_SECTIONS,
    **REPLAY_SECTIONS,
}

# A trial has either a timing section or a verification section
OPTIONAL_SECTIONS = (
    {"verification"}
    | set(VALIDATION_SECTIONS)
    | set(PROTECTED_STATE_SECTIONS)
    | set(TIMING_SECTIONS)
    | set(REPLAY_SECTIONS)
)
OPTIONAL_FIELDS = {
    "verification": {"map_memory_budget_bytes"},
    "network": {"blackhole_routes", "expected_nic", "reply_capable_sources", "netem"},
    "rss": {"key"},
    "limiter": {"entries_per_lru", "max_entries"}
    | VALIDATION_LIMITER_FIELDS
    | PROTECTED_STATE_LIMITER_FIELDS,
    "traffic": {
        "deadline_ms",
        "chaff_seed",
        "interleave",
        *ATTACK_PHASE_FIELDS,
        "prediction_transform",
        "echo_endpoint",
        "flow_seed",
        "packet_size",
        *ATTACK_TRAFFIC_FIELDS,
    },
    **VALIDATION_OPTIONAL_FIELDS,
    **PROTECTED_STATE_OPTIONAL_FIELDS,
    **TIMING_OPTIONAL_FIELDS,
    **REPLAY_OPTIONAL_FIELDS,
}


def derive_blackhole_routes(traffic, keys=None, base=DEFAULT_SOURCE_BASE):
    if traffic["key"] != "source":
        return []

    last = int(base) + (traffic["keys"] if keys is None else keys)
    excluded = sorted(
        {
            int(require_ipv4(traffic["source"], "traffic.source")),
            int(require_ipv4(traffic["destination"], "traffic.destination")),
        }
    )
    for address in excluded:
        if int(base) < address <= last:
            last += 1
    maximum = int(ipaddress.IPv4Address("10.255.255.255"))
    if last > maximum:
        fail("traffic.keys exhausts the generated source-address chaff range")

    first_network = ipaddress.ip_network(f"{base}/16")
    last_network = ipaddress.ip_network(f"{ipaddress.IPv4Address(last)}/16", strict=False)
    return [
        str(network)
        for network in ipaddress.summarize_address_range(
            first_network.network_address, last_network.broadcast_address
        )
    ]


def derive_deadline_ms(rate_pps):
    interval_ms = 1000 // rate_pps
    return max(1, interval_ms * 9 // 10)


def deep_merge(base, override):
    result = copy.deepcopy(base)
    for key, value in override.items():
        if key in result and isinstance(result[key], dict) and isinstance(value, dict):
            result[key] = deep_merge(result[key], value)
        else:
            result[key] = copy.deepcopy(value)
    return result


def dotted_get(mapping, path):
    current = mapping
    for part in path.split("."):
        if not isinstance(current, dict) or part not in current:
            fail(f"matrix path does not exist in defaults/overrides: {path}")
        current = current[part]
    return current


def dotted_set(mapping, path, value):
    parts = path.split(".")
    current = mapping
    for part in parts[:-1]:
        if not isinstance(current, dict) or part not in current:
            fail(f"matrix path does not exist in defaults/overrides: {path}")
        current = current[part]
    if not isinstance(current, dict) or parts[-1] not in current:
        fail(f"matrix path does not exist in defaults/overrides: {path}")
    current[parts[-1]] = copy.deepcopy(value)


def safe_name(value):
    if value == []:
        return "none"
    # Keep -5 and 5 apart, because the substitution below strips the sign
    if isinstance(value, (int, float)) and not isinstance(value, bool) and value < 0:
        value = f"neg{abs(value)}"
    name = re.sub(r"[^A-Za-z0-9-]+", "-", str(value)).strip("-")
    return name[:120] or "trial"


def validate_sections(trial):
    unknown_sections = set(trial) - set(ALLOWED_SECTIONS)
    if unknown_sections:
        fail(f"unknown trial sections: {', '.join(sorted(unknown_sections))}")

    missing = set(ALLOWED_SECTIONS) - OPTIONAL_SECTIONS - set(trial)
    if missing:
        fail(f"missing trial sections: {', '.join(sorted(missing))}")
    if ("timing" in trial) == ("verification" in trial):
        fail("trial requires exactly one of timing or verification")

    for section, allowed in ALLOWED_SECTIONS.items():
        if section not in trial:
            continue
        values = require_mapping(trial[section], section)
        unknown = set(values) - allowed
        if unknown:
            fail(f"unknown {section} options: {', '.join(sorted(unknown))}")

        missing_options = allowed - OPTIONAL_FIELDS.get(section, set()) - set(values)
        if missing_options:
            fail(f"missing {section} options: {', '.join(sorted(missing_options))}")


def validate_network(network):
    for key in ("victim_experiment_ip", "attacker_experiment_ip"):
        require_ipv4(network[key], f"network.{key}")

    reply_sources = network.get("reply_capable_sources", [])
    if not isinstance(reply_sources, list):
        fail("network.reply_capable_sources must be a list")
    for source in reply_sources:
        require_ipv4(source, "network.reply_capable_sources entry")
    if len(set(reply_sources)) != len(reply_sources):
        fail("network.reply_capable_sources must be distinct")

    require_int(network["queue_count"], "network.queue_count", 1, 64)
    require_bool(network["stop_irqbalance"], "network.stop_irqbalance")
    require_bool(network["disable_rps"], "network.disable_rps")

    affinity = require_mapping(network["irq_affinity"], "network.irq_affinity")
    required_affinity = {"enabled", "name_pattern", "cpus"}
    allowed_affinity = required_affinity | {"match_mode"}
    if not required_affinity <= set(affinity) or set(affinity) - allowed_affinity:
        fail("network.irq_affinity requires enabled, name_pattern and cpus; match_mode is optional")
    require_bool(affinity["enabled"], "network.irq_affinity.enabled")
    require_string(affinity["name_pattern"], "network.irq_affinity.name_pattern")

    match_mode = affinity.get("match_mode", "name")
    if match_mode not in IRQ_MATCH_MODES:
        fail(f"network.irq_affinity.match_mode must be one of {sorted(IRQ_MATCH_MODES)}")
    if match_mode == "name" and "{queue}" not in affinity["name_pattern"]:
        fail("network.irq_affinity.name_pattern must contain {queue}")
    if match_mode == "ordinal" and "{queue}" in affinity["name_pattern"]:
        fail("network.irq_affinity.name_pattern must not contain {queue} in ordinal mode")

    if not isinstance(affinity["cpus"], list):
        fail("network.irq_affinity.cpus must be a list")
    if affinity["enabled"] and len(affinity["cpus"]) != network["queue_count"]:
        fail("network.irq_affinity.cpus must contain one CPU per queue")
    for cpu in affinity["cpus"]:
        require_int(cpu, "network.irq_affinity CPU", 0)
    if affinity["enabled"] and len(set(affinity["cpus"])) != len(affinity["cpus"]):
        fail("network.irq_affinity.cpus must contain distinct CPUs")
    # irqbalance runs whenever the controller does not stop it and would move pinned IRQs
    if not network["stop_irqbalance"] and affinity["enabled"]:
        fail("network.irq_affinity must be disabled while irqbalance runs")

    if "expected_nic" in network:
        expected_nic = require_mapping(network["expected_nic"], "network.expected_nic")
        if set(expected_nic) != {"driver", "model", "link_speed_mbps"}:
            fail("network.expected_nic requires driver, model and link_speed_mbps")
        for key in ("driver", "model"):
            require_string(expected_nic[key], f"network.expected_nic.{key}")
        require_int(expected_nic["link_speed_mbps"], "network.expected_nic.link_speed_mbps", 1)

    if "netem" in network:
        validate_netem(network["netem"])
    return reply_sources


def validate_netem(netem):
    require_mapping(netem, "network.netem")
    if not netem or set(netem) - set(NETEM_POINTS):
        fail("network.netem must specify victim, attacker and/or attacker_ingress")

    required = {"delay_ms", "jitter_us"}
    for point, options in netem.items():
        require_mapping(options, f"network.netem.{point}")
        if not required <= set(options) <= required | {"limit_packets"}:
            fail(f"network.netem.{point} requires delay_ms and jitter_us and allows limit_packets")

        options.setdefault("limit_packets", NETEM_DEFAULT_LIMIT_PACKETS)
        require_int(options["delay_ms"], f"network.netem.{point}.delay_ms", 1, 1000)
        require_int(options["jitter_us"], f"network.netem.{point}.jitter_us", 0, 1_000_000)
        require_int(
            options["limit_packets"], f"network.netem.{point}.limit_packets", 1000, 1_000_000
        )


def emulated_rtt_bound_ms(network):
    """Bound the round trip that netem adds by its delays plus four jitter widths."""
    netem = network.get("netem", {})
    delay = sum(options["delay_ms"] for options in netem.values())
    jitter = sum(options["jitter_us"] for options in netem.values()) / 1000
    return delay + 4 * jitter


def validate_limiter(limiter):
    require_int(limiter["rate_pps"], "limiter.rate_pps", 1)
    require_int(limiter["burst"], "limiter.burst", 1)
    if limiter["key"] not in KEY_MODES:
        fail(f"limiter.key must be one of {sorted(KEY_MODES)}")
    if limiter["map_mode"] not in MAP_MODES:
        fail(f"limiter.map_mode must be one of {sorted(MAP_MODES)}")
    validate_sender_validation_limiter(limiter)
    validate_protected_state_limiter(limiter)

    if "entries_per_lru" in limiter:
        require_int(limiter["entries_per_lru"], "limiter.entries_per_lru", 1, 0xFFFFFFFF)
    if "max_entries" in limiter:
        require_int(limiter["max_entries"], "limiter.max_entries", 1, 0xFFFFFFFF)
    if limiter["map_mode"] in LOCAL_LRU_MODES and "entries_per_lru" not in limiter:
        fail("local-LRU map modes require limiter.entries_per_lru")
    if limiter["map_mode"] not in LOCAL_LRU_MODES and "max_entries" not in limiter:
        fail("common-LRU and hash map modes require limiter.max_entries")
    require_ipv4(limiter["target_source"], "limiter.target_source")


def validate_traffic(traffic, network):
    for key in ("destination", "source"):
        require_ipv4(traffic[key], f"traffic.{key}")
    if traffic["key"] not in KEY_MODES:
        fail(f"traffic.key must be one of {sorted(KEY_MODES)}")
    if traffic["protocol"] not in PROTOCOLS:
        fail(f"traffic.protocol must be one of {sorted(PROTOCOLS)}")

    prediction_transform = traffic.get("prediction_transform")
    if prediction_transform is not None and (
        not isinstance(prediction_transform, str)
        or prediction_transform not in {"none", "symmetric-or-xor"}
    ):
        fail("traffic.prediction_transform must be none or symmetric-or-xor")

    if traffic["target_queue"] is not None:
        require_int(traffic["target_queue"], "traffic.target_queue", 0, network["queue_count"] - 1)
    for key, minimum, maximum in (
        ("keys", 1, MAX_SOURCE_KEYS),
        ("packets_per_key", 1, None),
        ("rate_pps", 0, 1000000000),
        ("source_port", 1, 65535),
        ("destination_port", 1, 65535),
    ):
        require_int(traffic[key], f"traffic.{key}", minimum, maximum)
    if "packet_size" in traffic:
        require_int(traffic["packet_size"], "traffic.packet_size", 44, 1500)

    require_bool(traffic["dry_run_first"], "traffic.dry_run_first")
    traffic.setdefault("echo_endpoint", False)
    traffic.setdefault("flow_seed", 1)
    require_bool(traffic["echo_endpoint"], "traffic.echo_endpoint")
    require_int(traffic["flow_seed"], "traffic.flow_seed", 0, 0xFFFFFFFF)


def validate_attack_traffic(traffic, limiter):
    missing = [key for key in ATTACK_TRAFFIC_FIELDS if key not in traffic]
    if missing:
        fail(f"missing traffic options: {', '.join(missing)}")
    if traffic["chaff"] not in CHAFF_MODES:
        fail(f"traffic.chaff must be one of {sorted(CHAFF_MODES)}")
    require_int(traffic["warmup_packets"], "traffic.warmup_packets", 1)
    require_int(traffic["retry_packets"], "traffic.retry_packets", 1)
    if "chaff_seed" in traffic:
        require_int(traffic["chaff_seed"], "traffic.chaff_seed", 0, 0xFFFFFFFF)
    if "interleave" in traffic:
        require_bool(traffic["interleave"], "traffic.interleave")

    if "deadline_ms" not in traffic:
        traffic["deadline_ms"] = derive_deadline_ms(limiter["rate_pps"])
    require_int(traffic["deadline_ms"], "traffic.deadline_ms", 1)
    validate_attack_phases(traffic, limiter)


def attack_phase(traffic, key):
    return traffic.get(key, ATTACK_PHASE_FIELDS[key][0])


def validate_attack_phases(traffic, limiter):
    for key, (default, minimum, maximum) in ATTACK_PHASE_FIELDS.items():
        require_int(attack_phase(traffic, key), f"traffic.{key}", minimum, maximum)
    cycles = attack_phase(traffic, "cycles")
    during = attack_phase(traffic, "during_packets")
    if during > traffic["keys"]:
        fail("traffic.during_packets must not exceed traffic.keys")
    if traffic["keys"] * cycles > MAX_SOURCE_KEYS:
        fail("traffic.keys times traffic.cycles exhausts the chaff source range")
    if traffic["warmup_packets"] + cycles * (during + traffic["retry_packets"]) > (
        TARGET_AUDIT_EVENTS
    ):
        fail(f"target packets exceed the {TARGET_AUDIT_EVENTS}-event target audit")
    # The sender's deadline covers every cycle from the warmup to the last retry
    if traffic["deadline_ms"] <= (cycles - 1) * attack_phase(traffic, "cycle_gap_ms"):
        fail("traffic.deadline_ms must exceed the gaps between cycles")
    phases = any(
        attack_phase(traffic, key) != default[0] for key, default in ATTACK_PHASE_FIELDS.items()
    )
    protected = limiter["sketch_rows"] or limiter["protpen_table_buckets"]
    if phases and (protected or limiter["validate_senders"]):
        fail("attack phases require a limiter without sketch, table or sender validation")


def validate_blackhole_routes(network, traffic, keys=None, base=DEFAULT_SOURCE_BASE):
    if "blackhole_routes" not in network:
        network["blackhole_routes"] = derive_blackhole_routes(traffic, keys, base)

    if not isinstance(network["blackhole_routes"], list):
        fail("network.blackhole_routes must be a list")
    routes = []
    for route in network["blackhole_routes"]:
        require_string(route, "network.blackhole_routes entry")
        try:
            route_network = ipaddress.ip_network(route)
        except ValueError as error:
            fail(f"network.blackhole_routes entry must be a network: {error}")
        if not isinstance(route_network, ipaddress.IPv4Network):
            fail("network.blackhole_routes entries must be IPv4 networks")
        routes.append(route_network)

    if len(set(routes)) != len(routes):
        fail("network.blackhole_routes must not contain duplicates")
    return routes


def validate_verification(verification, traffic, rss):
    prediction_transform = traffic.get("prediction_transform")
    if "map_memory_budget_bytes" in verification:
        require_int(
            verification["map_memory_budget_bytes"], "verification.map_memory_budget_bytes", 1
        )
    if verification["expect"] not in EXPECTATIONS:
        fail(f"verification.expect must be one of {sorted(EXPECTATIONS)}")

    if verification["expect"] == "missteered":
        if traffic["chaff"] != "steered":
            fail("verification.expect missteered requires steered chaff")
        if prediction_transform is None:
            fail("verification.expect missteered requires traffic.prediction_transform")
        if rss["input_transform"] == "auto":
            fail("verification.expect missteered requires an explicit NIC RSS transform")
        if prediction_transform == rss["input_transform"]:
            fail("missteering requires a prediction transform different from the NIC transform")

    drain_seconds = verification["drain_seconds"]
    if (
        isinstance(drain_seconds, bool)
        or not isinstance(drain_seconds, (int, float))
        or not 0 <= drain_seconds < math.inf
    ):
        fail("verification.drain_seconds must be a finite nonnegative number")


def validate_trial(trial):
    validate_sections(trial)
    network = trial["network"]
    reply_sources = validate_network(network)

    rss = trial["rss"]
    if rss["input_transform"] not in TRANSFORMS:
        fail(f"rss.input_transform must be one of {sorted(TRANSFORMS)}")
    require_bool(rss["apply_equal"], "rss.apply_equal")
    rss.setdefault("key", "nic")
    if rss["key"] not in RSS_KEYS:
        fail(f"rss.key must be one of {sorted(RSS_KEYS)}")

    limiter = trial["limiter"]
    validate_limiter(limiter)
    traffic = trial["traffic"]
    validate_traffic(traffic, network)

    timing = trial.get("timing")
    replay = trial.get("replay")
    if replay is not None:
        validate_verification(trial["verification"], traffic, rss)
        validate_replay(trial, emulated_rtt_bound_ms(network))
        if {"validation", "benchmark", "live_contention"} & set(trial):
            fail("replay trials cannot use sender validation or protected-state workloads")
        routes = validate_blackhole_routes(network, traffic)
        flush = ipaddress.ip_network(replay["flush_network"])
        if not any(flush.subnet_of(route) for route in routes):
            fail(f"network.blackhole_routes do not cover the replay flush network {flush}")
    elif timing is None:
        validate_attack_traffic(traffic, limiter)
        validate_verification(trial["verification"], traffic, rss)
        # Every cycle sends fresh chaff sources
        keys = traffic["keys"] * attack_phase(traffic, "cycles")
        prefill = attack_phase(traffic, "prefill_sources") > 0
        if "blackhole_routes" not in network:
            network["blackhole_routes"] = derive_blackhole_routes(traffic, keys) + (
                [str(BACKGROUND_NETWORK)] if prefill else []
            )
        routes = validate_blackhole_routes(network, traffic, keys)
        if prefill and not any(BACKGROUND_NETWORK.subnet_of(route) for route in routes):
            fail(f"network.blackhole_routes do not cover prefill sources in {BACKGROUND_NETWORK}")
    else:
        validate_timing(timing, traffic, network)
        other_workloads = {"validation", "benchmark", "live_contention"} & set(trial)
        if limiter["validate_senders"] or other_workloads:
            fail("timing trials cannot use sender validation or protected-state workloads")

        keys, base = timing_sources(timing, traffic)
        if "blackhole_routes" not in network:
            network["blackhole_routes"] = derive_blackhole_routes(
                traffic, keys, base
            ) + background_routes(timing)
        routes = validate_blackhole_routes(network, traffic, keys, base)
        # Blind candidates move with the seed. A victim reply to an uncovered candidate would
        # leave through the default route.
        for subnet in map(ipaddress.ip_network, derive_blackhole_routes(traffic, keys, base)):
            if not any(subnet.subnet_of(route) for route in routes):
                fail(f"network.blackhole_routes do not cover generated sources in {subnet}")
        if timing["background_pps"] and not any(
            BACKGROUND_NETWORK.subnet_of(route) for route in routes
        ):
            fail(
                f"network.blackhole_routes do not cover background sources in {BACKGROUND_NETWORK}"
            )

        # A reply delayed past the timeout would count as lost
        bound = emulated_rtt_bound_ms(network)
        for key in ("timeout_ms", "anchor_timeout_ms"):
            if bound and timing[key] <= bound:
                fail(f"timing.{key} must exceed the emulated round trip bound of {bound:g} ms")

    # Live contention blackholes the attacker's own address to keep the victim's replies off the
    # experiment link
    endpoints = [
        ipaddress.ip_address(network[f"{role}_experiment_ip"]) for role in ("victim", "attacker")
    ]
    if "live_contention" not in trial and any(
        address in route for address in endpoints for route in routes
    ):
        fail("network.blackhole_routes must not contain either experiment endpoint")
    require_bool(trial["cleanup"]["detach"], "cleanup.detach")

    validation = trial.get("validation")
    if validation is not None:
        validate_sender_validation(validation, limiter, traffic, reply_sources)
    if limiter["validate_senders"] and not trial["cleanup"]["detach"]:
        fail("sender-validation trials require cleanup.detach=true")

    benchmark = trial.get("benchmark")
    if benchmark is not None:
        validate_benchmark(benchmark, validation, limiter, traffic)

    live = trial.get("live_contention")
    if live is not None:
        validate_live_contention(live, network, limiter, traffic, validation, benchmark)

    if limiter["key"] != "source" or traffic["key"] != "source":
        fail("verified attack trials currently require source keys")
    # Timing trials probe from the attacker's own source and audit no eviction target
    if timing is None and live is None and limiter["target_source"] != traffic["source"]:
        fail("limiter.target_source must equal traffic.source")
    if traffic["destination"] != network["victim_experiment_ip"]:
        fail("traffic.destination must equal network.victim_experiment_ip")
    if traffic["source"] != network["attacker_experiment_ip"]:
        fail("traffic.source must equal network.attacker_experiment_ip")


def validate_replay_sources(expanded):
    """Check that each replay trial ranks one earlier blind-candidate pool that it can route."""
    for index, entry in enumerate(expanded):
        trial = entry["settings"]
        if "replay" not in trial:
            continue

        replay = trial["replay"]
        sources = [
            earlier["settings"]
            for earlier in expanded[:index]
            if earlier["experiment"] == replay["ranking_from"]
        ]
        if not sources:
            fail(f"replay.ranking_from names no earlier experiment: {replay['ranking_from']}")
        if not all(
            "timing" in source and source["timing"]["blind_candidates"] for source in sources
        ):
            fail("replay.ranking_from must name blind-candidate timing runs")

        pools = {
            (
                source["timing"]["seed"],
                source["timing"]["trials"],
                source["traffic"]["source_port"],
                source["network"]["queue_count"],
            )
            for source in sources
        }
        if len(pools) != 1:
            fail("replay.ranking_from runs must measure one pool with one probe flow")
        _, trials, source_port, queue_count = pools.pop()
        # The ranking finds candidates on the probe's queue, so the probe flow is the target
        if (source_port, queue_count) != (
            trial["traffic"]["source_port"],
            trial["network"]["queue_count"],
        ):
            fail("a replay trial must target the probe flow and queues of its ranking runs")
        if replay["selected_count"] >= trials:
            fail("replay.selected_count must be smaller than the ranked pool")
        if replay["minimum_repeats"] > sum(source["timing"]["passes"] for source in sources):
            fail("replay.minimum_repeats exceeds the observations of its ranking runs")

        routes = [ipaddress.ip_network(route) for route in trial["network"]["blackhole_routes"]]
        flush = ipaddress.ip_network(replay["flush_network"])
        keys, base = timing_sources(sources[0]["timing"], sources[0]["traffic"])
        for subnet in map(
            ipaddress.ip_network, derive_blackhole_routes(sources[0]["traffic"], keys, base)
        ):
            if not any(subnet.subnet_of(route) for route in routes):
                fail(f"replay blackhole routes do not cover ranked sources in {subnet}")
            # Flush keys from the pool would add unranked candidates to every cycle
            if subnet.overlaps(flush):
                fail(f"replay.flush_network overlaps the ranked sources in {subnet}")


def expand_experiments(document):
    defaults = require_mapping(document.get("defaults"), "defaults")
    experiments = document.get("experiments")
    if not isinstance(experiments, list) or not experiments:
        fail("experiments must be a nonempty list")

    expanded = []
    for index, experiment in enumerate(experiments):
        experiment = require_mapping(experiment, f"experiments[{index}]")
        unknown = set(experiment) - {"name", "overrides", "matrix", "repetitions"}
        if unknown:
            fail(f"unknown experiment options: {', '.join(sorted(unknown))}")

        require_string(experiment.get("name"), f"experiments[{index}].name")
        overrides = require_mapping(experiment.get("overrides", {}), "overrides")
        base = deep_merge(defaults, overrides)
        # A null override removes a section of the defaults, so a replay entry can drop timing
        for section in [section for section, value in base.items() if value is None]:
            del base[section]
        matrix = require_mapping(experiment.get("matrix", {}), "matrix")
        repetitions = experiment.get("repetitions", 1)
        require_int(repetitions, "repetitions", 1)

        paths = list(matrix)
        choices = []
        for path in paths:
            require_string(path, "matrix path")
            dotted_get(base, path)
            values = matrix[path]
            if not isinstance(values, list) or not values:
                fail(f"matrix value for {path} must be a nonempty list")
            choices.append(values)

        products = itertools.product(*choices) if choices else [()]
        for combination in products:
            trial = copy.deepcopy(base)
            labels = []
            for path, value in zip(paths, combination):
                dotted_set(trial, path, value)
                key = MATRIX_NAME_KEYS.get(path, safe_name(path))
                labels.append(f"{key}-{safe_name(value)}")

            validate_trial(trial)
            base_name = "_".join([safe_name(experiment["name"]), *labels])[:120].rstrip("-_")
            for repetition in range(1, repetitions + 1):
                name = base_name if repetitions == 1 else f"{base_name}_r{repetition:02d}"
                expanded.append(
                    {
                        "name": name,
                        "experiment": experiment["name"],
                        "settings": copy.deepcopy(trial),
                    }
                )

    validate_replay_sources(expanded)
    assign_rss_key_seeds(expanded)
    return expanded


def assign_rss_key_seeds(expanded):
    """Derive a seeded RSS key from each timing pool and give a replay its pool's key."""
    pools = {}
    for entry in expanded:
        trial = entry["settings"]
        if "timing" in trial:
            pools.setdefault(entry["experiment"], (trial["rss"]["key"], trial["timing"]["seed"]))
        if trial["rss"]["key"] != "seeded":
            continue
        if "timing" in trial:
            trial["rss"]["key_seed"] = trial["timing"]["seed"]
        elif "replay" in trial:
            # The ranked candidates share the probe's queue only under the pool's key
            key, seed = pools[trial["replay"]["ranking_from"]]
            if key != "seeded":
                fail("a replay with a seeded RSS key must rank runs with a seeded key")
            trial["rss"]["key_seed"] = seed
        else:
            fail("rss.key seeded requires timing or replay trials")


def load_configuration(path):
    try:
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as error:
        fail(f"could not read YAML configuration: {error}")

    document = require_mapping(document, "configuration")
    version = document.get("version")
    if type(version) is not int or version != 1:
        fail("configuration version must be 1")
    unknown = set(document) - {"version", "controller", "defaults", "experiments"}
    if unknown:
        fail(f"unknown top-level options: {', '.join(sorted(unknown))}")

    controller = deep_merge(
        CONTROLLER_DEFAULTS, require_mapping(document.get("controller", {}), "controller")
    )
    unknown_controller = set(controller) - set(CONTROLLER_DEFAULTS)
    if unknown_controller:
        fail(f"unknown controller options: {', '.join(sorted(unknown_controller))}")

    for key in ("remote_repository", "remote_trial_root", "results_directory"):
        require_string(controller[key], f"controller.{key}")
    if not controller["remote_repository"].startswith("/") or not controller[
        "remote_trial_root"
    ].startswith("/"):
        fail("remote repository and trial root must be absolute paths")
    if not re.fullmatch(r"/tmp/[A-Za-z0-9][A-Za-z0-9._-]*", controller["remote_trial_root"]):
        fail("controller.remote_trial_root must be a direct child of /tmp")

    if not isinstance(controller["ssh_options"], list) or not all(
        isinstance(option, str) for option in controller["ssh_options"]
    ):
        fail("controller.ssh_options must be a list of strings")
    require_int(controller["command_timeout_seconds"], "controller.command_timeout_seconds", 1)

    for key in (
        "require_clean",
        "require_same_commit",
        "require_setup_ready",
        "build",
        "run_tests",
        "continue_on_failure",
    ):
        require_bool(controller[key], f"controller.{key}")

    return controller, expand_experiments(document)
