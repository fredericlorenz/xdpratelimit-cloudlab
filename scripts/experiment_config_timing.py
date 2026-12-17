"""Validate RTT timing trial settings."""

import ipaddress
import math
import re

from config_checks import fail, require_bool, require_fraction, require_int

RTT_SOURCES = {"user", "kernel"}
PROBE_PLACEMENTS = {"middle", "end"}
# Blind candidates and prefill keys share one seeded /16, as in trafficgen
MAX_BLIND_CANDIDATES = 65_534
MAX_FRESH_KEYS = 10_223_615
# trafficgen's collateral profile draws background sources from this network
BACKGROUND_NETWORK = ipaddress.ip_network("10.200.0.0/16")
IDLE_STATE_NAME = re.compile(r"[A-Za-z0-9_-]{1,32}")

TIMING_MATRIX_NAME_KEYS = {
    "traffic.keys": "keys",
    "traffic.packets_per_key": "packets",
    "traffic.target_queue": "queue",
    "timing.seed": "seed",
    "timing.blind_candidates": "blind",
    "timing.order_seed": "order",
    "timing.prefill_keys": "prefill",
    "timing.rtt_source": "rtt",
    "timing.probe_placement": "probe",
    "timing.passes": "passes",
    "timing.adjacent_passes": "adjacent",
    "timing.loaded_probes": "probes-per-trial",
    "timing.attach_limiter": "limiter",
    "timing.disabled_idle_states": "idle-off",
    "timing.background_pps": "background-pps",
}

TIMING_SECTIONS = {
    "timing": {
        "trials",
        "timeout_ms",
        "anchor_timeout_ms",
        "interval_ms",
        "burst_destination_port",
        "seed",
        "permutations",
        "alpha",
        "min_auc",
        "expect_effect",
        "fresh_keys",
        "paired_trials",
        "blind_candidates",
        "order_seed",
        "prefill_keys",
        "rtt_source",
        "probe_placement",
        "passes",
        "adjacent_passes",
        "loaded_probes",
        "attach_limiter",
        "disabled_idle_states",
        "background_pps",
        "background_sources",
        "background_seconds",
    },
}

TIMING_OPTIONAL_FIELDS = {
    "timing": {
        "paired_trials",
        "blind_candidates",
        "order_seed",
        "prefill_keys",
        "rtt_source",
        "probe_placement",
        "passes",
        "adjacent_passes",
        "loaded_probes",
        "attach_limiter",
        "disabled_idle_states",
        "background_pps",
        "background_sources",
        "background_seconds",
    },
}


def validate_timing(timing, traffic, network):
    timing.setdefault("paired_trials", False)
    timing.setdefault("blind_candidates", False)
    timing.setdefault("order_seed", 0)
    timing.setdefault("prefill_keys", 0)
    timing.setdefault("rtt_source", "user")
    timing.setdefault("probe_placement", "middle")
    timing.setdefault("passes", 1)
    timing.setdefault("adjacent_passes", False)
    timing.setdefault("loaded_probes", 1)
    timing.setdefault("attach_limiter", True)
    timing.setdefault("disabled_idle_states", [])
    timing.setdefault("background_pps", 0)
    timing.setdefault("background_sources", 1024)
    timing.setdefault("background_seconds", 10)

    for key, minimum, maximum in (
        ("trials", 2, 1_000_000),
        ("timeout_ms", 1, 60_000),
        ("anchor_timeout_ms", 1, 60_000),
        ("interval_ms", 0, 60_000),
        ("burst_destination_port", 1, 65_535),
        ("seed", 1, 2**64 - 1),
        ("permutations", 1, 1_000_000),
        ("order_seed", 0, 2**64 - 1),
        ("prefill_keys", 0, MAX_BLIND_CANDIDATES),
        ("passes", 1, 100),
        ("loaded_probes", 1, 16),
        ("background_pps", 0, 2_000_000),
        ("background_sources", 1, BACKGROUND_NETWORK.num_addresses - 1),
        ("background_seconds", 1, 600),
    ):
        require_int(timing[key], f"timing.{key}", minimum, maximum)

    for key in (
        "expect_effect",
        "fresh_keys",
        "paired_trials",
        "blind_candidates",
        "adjacent_passes",
        "attach_limiter",
    ):
        require_bool(timing[key], f"timing.{key}")

    require_fraction(timing["alpha"], "timing.alpha")
    require_fraction(timing["min_auc"], "timing.min_auc")
    if timing["min_auc"] < 0.5:
        fail("timing.min_auc must be at least 0.5")

    if timing["rtt_source"] not in RTT_SOURCES:
        fail(f"timing.rtt_source must be one of {sorted(RTT_SOURCES)}")
    if timing["probe_placement"] not in PROBE_PLACEMENTS:
        fail(f"timing.probe_placement must be one of {sorted(PROBE_PLACEMENTS)}")

    if timing["order_seed"] and not timing["fresh_keys"]:
        fail("timing.order_seed requires fresh timing keys")
    if timing["prefill_keys"] and not timing["blind_candidates"]:
        fail("timing.prefill_keys requires blind candidates")
    if timing["passes"] > 1 and not timing["blind_candidates"]:
        fail("timing.passes requires blind candidates")
    if timing["adjacent_passes"] and timing["passes"] < 2:
        fail("timing.adjacent_passes requires timing.passes of at least 2")
    if timing["trials"] * timing["passes"] > 1_000_000:
        fail("timing.trials times timing.passes exceeds 1000000")

    if timing["loaded_probes"] > 1:
        if timing["probe_placement"] != "middle":
            fail("timing.loaded_probes requires middle placement")
        if traffic["keys"] != 1:
            fail("timing.loaded_probes requires exactly one key per trial")
        if traffic["packets_per_key"] < timing["loaded_probes"] + 1:
            fail("timing.loaded_probes needs more burst packets than probes")

    if traffic["protocol"] != "udp":
        fail("timing trials require UDP traffic")
    if traffic["keys"] * traffic["packets_per_key"] < 2:
        fail("timing trials require at least two burst packets")
    if timing["burst_destination_port"] == traffic["destination_port"]:
        fail("timing burst and echo destination ports must differ")
    if timing["paired_trials"] and timing["trials"] % 2:
        fail("timing.paired_trials requires an even timing.trials value")

    if timing["blind_candidates"]:
        if not timing["fresh_keys"]:
            fail("timing.blind_candidates requires fresh timing keys")
        if timing["paired_trials"]:
            fail("timing.blind_candidates cannot use paired class trials")
        if traffic["keys"] != 1:
            fail("timing.blind_candidates requires exactly one key per trial")
        if timing["trials"] + timing["prefill_keys"] > MAX_BLIND_CANDIDATES:
            fail("timing.blind_candidates exceeds its seeded /16 source network")
    if timing["fresh_keys"] and traffic["keys"] * timing["trials"] > MAX_FRESH_KEYS:
        fail("fresh timing keys exhaust the generated source-address range")

    states = timing["disabled_idle_states"]
    if not isinstance(states, list) or not all(
        isinstance(state, str) and IDLE_STATE_NAME.fullmatch(state) for state in states
    ):
        fail("timing.disabled_idle_states must be a list of cpuidle state names")
    if len(set(states)) != len(states):
        fail("timing.disabled_idle_states must be distinct")
    # The states are disabled on the CPUs that serve the receive queues
    if states and not network["irq_affinity"]["enabled"]:
        fail("timing.disabled_idle_states requires network.irq_affinity")


def background_packets_per_source(timing):
    """Return how many packets each background source sends to cover the configured duration."""
    packets = timing["background_pps"] * timing["background_seconds"]
    return math.ceil(packets / timing["background_sources"])


def background_routes(timing):
    """Return the blackhole routes the victim needs for its replies to background sources."""
    return [str(BACKGROUND_NETWORK)] if timing["background_pps"] else []


def timing_sources(timing, traffic):
    """Return the number of generated sources and the address before the first."""
    keys = traffic["keys"]
    if timing["fresh_keys"]:
        keys *= timing["trials"]
    # Prefill keys continue the blind candidate sequence
    keys += timing["prefill_keys"]

    if timing["blind_candidates"]:
        return keys, ipaddress.IPv4Address(f"10.{100 + timing['seed'] % 4}.0.0")
    return keys, ipaddress.IPv4Address("10.100.0.0")
