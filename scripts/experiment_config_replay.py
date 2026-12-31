"""Validate replay trials, which rank their session's earlier timing runs and replay the result."""

import ipaddress

from config_checks import fail, require_int, require_string

SELECTIONS = {"ranked", "random"}
# A random control set may well fail, so it measures the outcome rather than requiring a reset
REPLAY_EXPECTATIONS = {"reset", "either"}
RANKING_AGGREGATES = {"median", "mean", "trimmed"}
RANKING_RTT_SOURCES = {"user", "kernel"}
RANKING_DIRECTIONS = {"slower", "faster", "auto"}
# The oracle gives up on a cycle after 900 ms, before the target's next token at 1 pps
REPLAY_LIMITER_RATE_PPS = 1

REPLAY_MATRIX_NAME_KEYS = {
    "replay.selection": "selection",
    "replay.random_seed": "random-seed",
    "replay.selected_count": "selected",
}

REPLAY_DEFAULTS = {
    "random_seed": 1,
    "packets_per_key": 2,
    "minimum_repeats": 5,
    "rtt_source": "kernel",
    "aggregate": "mean",
    "direction": "slower",
    "chaff_port": 1235,
    "flush_network": "10.192.0.0/11",
    "flush_keys": 512,
    "seed": 317,
    "anchor_timeout_ms": 250,
    "timeout_ms": 20,
    "settle_ms": 5,
}

REPLAY_SECTIONS = {
    "replay": {"ranking_from", "selection", "selected_count", "prefix_sizes", "cycles"}
    | set(REPLAY_DEFAULTS),
}
REPLAY_OPTIONAL_FIELDS = {"replay": set(REPLAY_DEFAULTS)}


def validate_replay(trial, rtt_bound_ms):
    replay = trial["replay"]
    for key, value in REPLAY_DEFAULTS.items():
        replay.setdefault(key, value)

    require_string(replay["ranking_from"], "replay.ranking_from")
    if replay["selection"] not in SELECTIONS:
        fail(f"replay.selection must be one of {sorted(SELECTIONS)}")
    if replay["rtt_source"] not in RANKING_RTT_SOURCES:
        fail(f"replay.rtt_source must be one of {sorted(RANKING_RTT_SOURCES)}")
    if replay["aggregate"] not in RANKING_AGGREGATES:
        fail(f"replay.aggregate must be one of {sorted(RANKING_AGGREGATES)}")
    if replay["direction"] not in RANKING_DIRECTIONS:
        fail(f"replay.direction must be one of {sorted(RANKING_DIRECTIONS)}")

    for key, minimum, maximum in (
        ("random_seed", 0, 2**32 - 1),
        ("selected_count", 1, 65_534),
        ("cycles", 1, 1000),
        ("packets_per_key", 1, 64),
        ("minimum_repeats", 2, 10_000),
        ("chaff_port", 1, 65_535),
        ("flush_keys", 1, 2**24),
        ("seed", 0, 2**32 - 1),
        ("anchor_timeout_ms", 1, 60_000),
        ("timeout_ms", 1, 60_000),
        ("settle_ms", 0, 60_000),
    ):
        require_int(replay[key], f"replay.{key}", minimum, maximum)

    sizes = replay["prefix_sizes"]
    if (
        not isinstance(sizes, list)
        or not sizes
        or not all(type(size) is int and size >= 1 for size in sizes)
        or sizes != sorted(set(sizes))
    ):
        fail("replay.prefix_sizes must be unique ascending positive integers")
    if sizes[-1] > replay["selected_count"]:
        fail("replay.prefix_sizes must not exceed replay.selected_count")

    try:
        flush = ipaddress.ip_network(replay["flush_network"])
    except (TypeError, ValueError) as error:
        fail(f"replay.flush_network must be an IPv4 network: {error}")
    if not isinstance(flush, ipaddress.IPv4Network):
        fail("replay.flush_network must be an IPv4 network")
    if replay["flush_keys"] > flush.num_addresses - 2:
        fail("replay.flush_keys exceeds replay.flush_network")
    # A flush key with an endpoint address would refresh or evict the target itself
    network = trial["network"]
    endpoints = (network["victim_experiment_ip"], network["attacker_experiment_ip"])
    if any(ipaddress.ip_address(address) in flush for address in endpoints):
        fail("replay.flush_network contains an experiment endpoint")

    if trial["verification"]["expect"] not in REPLAY_EXPECTATIONS:
        fail(f"replay verification.expect must be one of {sorted(REPLAY_EXPECTATIONS)}")
    if trial["limiter"]["rate_pps"] != REPLAY_LIMITER_RATE_PPS:
        fail(f"replay trials require limiter.rate_pps {REPLAY_LIMITER_RATE_PPS}")
    if replay["chaff_port"] == trial["traffic"]["destination_port"]:
        fail("replay.chaff_port must differ from the echo port")
    if "blackhole_routes" not in trial["network"]:
        fail("replay trials require explicit network.blackhole_routes")

    # A reply delayed past the timeout would count as a blocked target
    for key in ("timeout_ms", "anchor_timeout_ms"):
        if rtt_bound_ms and replay[key] <= rtt_bound_ms:
            fail(f"replay.{key} must exceed the emulated round trip bound of {rtt_bound_ms:g} ms")
