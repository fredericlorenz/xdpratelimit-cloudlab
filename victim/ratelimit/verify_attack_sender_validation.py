"""Verify sender validation in attack trials."""

from stats import counters, decode, number, one

AUTH_CONFIG_FIELDS = ("interval_ns", "tolerance_ns", "daddr", "port", "enabled")
AUTH_STATS_FIELDS = ("control_passed", "control_dropped", "new_key_rejected", "permission_consumed")


def admission_evidence(maps):
    config = maps.get("rl_auth_cfg")
    if config is None:
        return None
    entry = one(config["entries"])
    if number(entry["key"]) != 0:
        raise ValueError("unexpected rl_auth_cfg key")
    value = entry["value"]
    enabled = (
        number(value["enabled"])
        if isinstance(value, dict)
        else decode(value, AUTH_CONFIG_FIELDS, "=QQIHH")["enabled"]
    )
    if enabled not in (0, 1):
        raise ValueError("invalid sender-validation setting")
    if enabled == 0:
        return None

    entry = one(maps["rl_auth_stats"]["entries"])
    if number(entry["key"]) != 0:
        raise ValueError("unexpected rl_auth_stats key")
    totals = dict.fromkeys(AUTH_STATS_FIELDS, 0)
    for cpu in entry["values"]:
        for field, value in decode(cpu["value"], AUTH_STATS_FIELDS, "=QQQQ").items():
            totals[field] += value
    return totals


def admission_diagnostics(admission, maps, summary, require):
    state_inserts = sum(
        counters(cpu["value"])["map_inserts"]
        for entry in maps["rl_stats"]["entries"]
        for cpu in entry["values"]
    )

    require(
        admission["new_key_rejected"] == summary["chaff_sent"],
        "validation did not reject every chaff packet",
    )
    require(
        admission["permission_consumed"] == 1,
        "validation did not consume exactly one target permit",
    )
    require(state_inserts == 1, "validation allowed unexpected limiter state insertions")
    return {"admission_stats": admission, "state_map_insertions": state_inserts}
