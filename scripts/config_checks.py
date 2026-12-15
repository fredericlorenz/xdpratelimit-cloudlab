"""Shared type and range checks for YAML experiment settings."""

import ipaddress


def fail(message):
    raise ValueError(message)


def require_mapping(value, name):
    if not isinstance(value, dict):
        fail(f"{name} must be a mapping")
    return value


def require_bool(value, name):
    if not isinstance(value, bool):
        fail(f"{name} must be true or false")


def require_int(value, name, minimum=0, maximum=None):
    if isinstance(value, bool) or not isinstance(value, int):
        fail(f"{name} must be an integer")
    if value < minimum or (maximum is not None and value > maximum):
        suffix = f"..{maximum}" if maximum is not None else " or greater"
        fail(f"{name} must be {minimum}{suffix}")


def require_string(value, name):
    if not isinstance(value, str) or not value or "\n" in value or "\r" in value:
        fail(f"{name} must be a nonempty single-line string")


def require_fraction(value, name):
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 < value <= 1:
        fail(f"{name} must be a number in (0, 1]")


def require_ipv4(value, name):
    require_string(value, name)
    try:
        address = ipaddress.ip_address(value)
    except ValueError as error:
        fail(f"{name} must be an IPv4 address: {error}")
    if not isinstance(address, ipaddress.IPv4Address):
        fail(f"{name} must be an IPv4 address")
    return address
