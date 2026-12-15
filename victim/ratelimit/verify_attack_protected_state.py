"""Verify the penalty sketch and protected penalty table in attack trials."""

from collections import Counter

from stats import counters, decode, number, one

SKETCH_CONFIG_FIELDS = ("sketch_rows", "sketch_columns", "sketch_seed")
PROTPEN_TABLE_CONFIG_FIELDS = ("buckets", "ways", "seed", "seed_high")
PROTPEN_TABLE_STATS_FIELDS = (
    "protected_pass",
    "protected_drop",
    "promotions",
    "promotion_full",
    "promotion_busy",
    "guard_busy_drop",
    "cold_miss_attempts",
    "reused_recovered",
    "errors",
)


def protpen_table_evidence(maps):
    config_map = maps.get("rl_protpen_tcfg")
    if config_map is None:
        return None
    entry = one(config_map["entries"])
    if number(entry["key"]) != 0:
        raise ValueError("unexpected rl_protpen_tcfg key")
    config = decode(entry["value"], PROTPEN_TABLE_CONFIG_FIELDS, "=IIQQ")
    if config["buckets"] == 0:
        return None

    buckets, ways = config["buckets"], config["ways"]
    if buckets > 65536 or buckets & (buckets - 1) or not 1 <= ways <= 8:
        raise ValueError("invalid protected penalty table dimensions")
    table_info = maps["rl_protpen_tbl"]["info"]
    if number(table_info["max_entries"]) != buckets:
        raise ValueError("protected penalty table size differs from configuration")

    entry = one(maps["rl_protpen_tst"]["entries"])
    if number(entry["key"]) != 0:
        raise ValueError("unexpected rl_protpen_tst key")
    totals = dict.fromkeys(PROTPEN_TABLE_STATS_FIELDS, 0)
    for cpu in entry["values"]:
        for field, value in decode(cpu["value"], PROTPEN_TABLE_STATS_FIELDS, "=9Q").items():
            totals[field] += value

    return {
        "config": config,
        "stats": totals,
        "raw_table_bytes": buckets * number(table_info["bytes_value"]),
    }


def check_sketch_config(config, maps, require):
    require(
        config["map_mode"] == 1
        and 1 <= config["sketch_rows"] <= 4
        and 16 <= config["sketch_columns"] <= 65536
        and not config["sketch_columns"] & (config["sketch_columns"] - 1),
        "invalid penalty-sketch configuration",
    )

    for name, size in (
        ("rl_sketch_tat", config["sketch_rows"] * config["sketch_columns"]),
        ("rl_sketch_guard", config["sketch_columns"]),
    ):
        require(
            name in maps and maps.get(name, {}).get("info", {}).get("max_entries") == size,
            f"{name} size differs from penalty-sketch configuration",
        )


def sketch_diagnostics(maps, events, require):
    sketch_fields = (
        "sketch_misses",
        "sketch_inherited",
        "sketch_rate_drop",
        "sketch_busy_drop",
        "sketch_fail_drop",
    )
    sketch_stats = {
        field: sum(
            counters(cpu["value"])[field]
            for entry in maps["rl_stats"]["entries"]
            for cpu in entry["values"]
        )
        for field in sketch_fields
    }

    target_sketch_drops = sum(event["action"] == 13 for event in events)
    require(
        sketch_stats["sketch_rate_drop"] >= target_sketch_drops,
        "sketch drop counters are below target events",
    )
    return {
        "sketch_stats": sketch_stats,
        "sketch_chaff_rate_drops": sketch_stats["sketch_rate_drop"] - target_sketch_drops,
    }


def check_protpen_table(protpen_table, config, events, require):
    require(config["map_mode"] == 1, "protected penalty table requires shared-local mode")
    target_actions = Counter(event["action"] for event in events)
    table_stats = protpen_table["stats"]

    for field, action in (
        ("promotions", 6),
        ("protected_pass", 7),
        ("protected_drop", 8),
        ("promotion_full", 9),
        ("errors", 11),
        ("guard_busy_drop", 12),
    ):
        require(
            table_stats[field] >= target_actions[action],
            f"protected penalty table {field} is below audited target events",
        )
    require(
        table_stats["promotion_busy"] + table_stats["guard_busy_drop"] >= target_actions[10],
        "protected penalty table busy count is incomplete",
    )


def valid_table_warmup_drops(drops):
    promoted_at = next((i for i, action in enumerate(drops) if action == 6), None)
    if promoted_at is None:
        return all(action in (1, 9, 10, 11) for action in drops)
    return all(action in (1, 9, 10, 11) for action in drops[:promoted_at]) and all(
        action == 8 for action in drops[promoted_at + 1 :]
    )


def retry_sketch_protected(retry, blocked, inits):
    return (
        any(e["action"] == 13 for e in retry)
        and all(
            e["action"] in (13, 14)
            and e["created_ns"] == 0
            and (e["action"] == 14 or e["prior_tat_ns"] >= blocked["prior_tat_ns"])
            for e in retry
        )
        and len(inits) == 1
    )


def retry_sketch_busy(retry, inits):
    return all(e["action"] == 14 and e["created_ns"] == 0 for e in retry) and len(inits) == 1


def retry_table_protected(warmup_actions, retry, inits):
    return (
        6 in warmup_actions
        and all(e["action"] == 8 and e["created_ns"] == 0 for e in retry)
        and len(inits) == 1
    )


def retry_table_retained(retry, first, inits):
    return (
        len(inits) == 1
        and retry[0]["action"] in (1, 6, 9, 10)
        and all(
            (e["action"] in (1, 6, 9, 10) and e["created_ns"] == first["created_ns"])
            or (
                e["action"] == 8
                and e["created_ns"] == 0
                and any(prior["action"] == 6 for prior in retry[:i])
            )
            for i, e in enumerate(retry)
        )
    )
