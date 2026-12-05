#!/usr/bin/env python3
"""Resolve attacker-observed calibration profiles into oracle settings."""

import ipaddress
import json
from pathlib import Path
from types import SimpleNamespace

DEFAULTS = {
    "interface": "ens19",
    "source": "10.77.0.2",
    "destination": "10.77.0.1",
    "source_port": 50000,
    "destination_port": 1234,
    "chaff_port": 1235,
    "flush_network": "10.192.0.0/11",
    "flush_keys": 512,
    "seed": 1,
    "anchor_timeout_ms": 250,
    "timeout_ms": 20,
    "deadline_ms": 900,
    "recovery_wait_ms": 1050,
    "settle_ms": 5,
    "pace_us": 0,
    "burst_packets": 1,
    "chaff_packets_per_key": 2,
    "max_online_packets": 4_000_000,
}
TARGET_FIELDS = (
    "interface", "source", "destination", "source_port", "destination_port",
    "chaff_port",
)
POSITIVE_FIELDS = (
    "flush_keys", "anchor_timeout_ms", "timeout_ms", "deadline_ms",
    "recovery_wait_ms", "burst_packets", "chaff_packets_per_key",
    "max_online_packets",
)
NONNEGATIVE_FIELDS = ("seed", "settle_ms", "pace_us")


def add_profile_options(parser, *, timing=True):
    parser.add_argument("--oracle-profile", type=Path,
                        help="attacker-only calibration JSON")
    parser.add_argument("--burst-packets", type=int,
                        help="admitted packets needed to exhaust a fresh target")
    parser.add_argument("--chaff-packets-per-key", type=int,
                        help="packets sent per distinct chaff source key")
    parser.add_argument("--recovery-wait-ms", type=int,
                        help="wait before retrying an unavailable anchor")
    parser.add_argument("--max-online-packets", type=int,
                        help="hard ceiling for packets sent by this process")
    if timing:
        parser.add_argument("--timeout-ms", type=int)
        parser.add_argument("--anchor-timeout-ms", type=int)
        parser.add_argument("--deadline-ms", type=int)
        parser.add_argument("--settle-ms", type=int)
        parser.add_argument("--pace-us", type=int)


def load_profile(path):
    document = json.loads(Path(path).read_text(encoding="utf-8"))
    if (document.get("schema_version") != 1 or
            document.get("kind") != "attacker_oracle_profile" or
            document.get("status") != "complete"):
        raise ValueError("oracle profile is not a completed calibration")

    target = document.get("target", {})
    operating = document.get("operational", {})
    if not isinstance(target, dict) or not isinstance(operating, dict):
        raise ValueError("oracle profile has invalid target or operational values")

    unknown = (set(target) - set(TARGET_FIELDS) |
               set(operating) - (set(DEFAULTS) - set(TARGET_FIELDS)))
    if unknown:
        raise ValueError(f"oracle profile contains unsupported fields: {sorted(unknown)}")
    return document


def ipv4(value, name):
    try:
        address = ipaddress.ip_address(value)
    except ValueError as error:
        raise ValueError(f"{name} must be an IPv4 address: {error}") from error
    if not isinstance(address, ipaddress.IPv4Address):
        raise ValueError(f"{name} must be an IPv4 address")
    return address


def validate_settings(values):
    if (not isinstance(values["interface"], str) or not values["interface"] or
            "\0" in values["interface"]):
        raise ValueError("interface must be a nonempty NIC name")

    source = ipv4(values["source"], "source")
    destination = ipv4(values["destination"], "destination")
    if source == destination:
        raise ValueError("source and destination must differ")

    for field in POSITIVE_FIELDS:
        if type(values[field]) is not int or values[field] < 1:
            raise ValueError(f"{field} must be a positive integer")
    for field in NONNEGATIVE_FIELDS:
        if type(values[field]) is not int or values[field] < 0:
            raise ValueError(f"{field} must be a nonnegative integer")
    for field in ("source_port", "destination_port", "chaff_port"):
        if type(values[field]) is not int or not 1 <= values[field] <= 65535:
            raise ValueError(f"{field} must be a UDP port in 1..65535")
    if values["destination_port"] == values["chaff_port"]:
        raise ValueError("destination and chaff ports must differ")

    try:
        flush = ipaddress.ip_network(values["flush_network"], strict=True)
    except ValueError as error:
        raise ValueError(f"flush_network must be an IPv4 network: {error}") from error
    if not isinstance(flush, ipaddress.IPv4Network) or flush.num_addresses < 4:
        raise ValueError("flush_network must be an IPv4 network with usable hosts")
    if values["flush_keys"] > flush.num_addresses - 2:
        raise ValueError("flush_keys exceeds the flush network")
    if source in flush or destination in flush:
        raise ValueError("flush network must not contain either endpoint")
    if values["deadline_ms"] <= values["timeout_ms"]:
        raise ValueError("deadline_ms must exceed timeout_ms")


def resolve_oracle_settings(args, *, defaults=None, source_target=None):
    values = dict(DEFAULTS)
    if defaults:
        values.update(defaults)

    profile_path = getattr(args, "oracle_profile", None)
    if profile_path is not None:
        profile = load_profile(profile_path)
        values.update(profile["target"])
        values.update(profile["operational"])
        if source_target:
            for field, value in source_target.items():
                if field in profile["target"] and profile["target"][field] != value:
                    raise ValueError(f"oracle profile {field} differs from the saved target")

    if source_target:
        values.update(source_target)

    for field in values:
        explicit = getattr(args, field, None)
        if explicit is not None:
            if source_target and field in source_target and explicit != source_target[field]:
                raise ValueError(f"explicit {field} differs from the saved target")
            values[field] = explicit

    validate_settings(values)
    return SimpleNamespace(**values)


def settings_document(settings):
    return {field: getattr(settings, field) for field in DEFAULTS}
