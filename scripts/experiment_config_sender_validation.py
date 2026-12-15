"""Validate sender-validation trial settings."""

from config_checks import fail, require_bool, require_int

VALIDATION_MODES = {"admission", "replay", "budget", "handshake", "hot-path"}
VALIDATION_MATRIX_NAME_KEYS = {"limiter.validate_senders": "validate"}

# Sender-validation limiter options are all optional
VALIDATION_LIMITER_FIELDS = {
    "validate_senders",
    "validation_pps",
    "validation_burst",
    "validation_lifetime_seconds",
}

VALIDATION_SECTIONS = {
    "validation": {
        "mode",
        "sources",
        "packets",
        "samples",
        "pace_ms",
        "pace_us",
        "expect_budget_drops",
        "repeat",
        "rounds",
    },
}

VALIDATION_OPTIONAL_FIELDS = {
    "validation": {
        "packets",
        "samples",
        "pace_ms",
        "pace_us",
        "expect_budget_drops",
        "repeat",
        "rounds",
    },
}


def validate_sender_validation_limiter(limiter):
    limiter.setdefault("validate_senders", False)
    limiter.setdefault("validation_pps", 100)
    limiter.setdefault("validation_burst", 20)
    limiter.setdefault("validation_lifetime_seconds", 10)

    require_bool(limiter["validate_senders"], "limiter.validate_senders")
    require_int(limiter["validation_pps"], "limiter.validation_pps", 1, 1000000000)
    require_int(limiter["validation_burst"], "limiter.validation_burst", 1, 0xFFFFFFFF)
    require_int(
        limiter["validation_lifetime_seconds"], "limiter.validation_lifetime_seconds", 1, 3600
    )


def validate_sender_validation(validation, limiter, traffic, reply_sources):
    if validation["mode"] not in VALIDATION_MODES:
        fail(f"validation.mode must be one of {sorted(VALIDATION_MODES)}")
    sources = validation["sources"]
    if not isinstance(sources, list) or any(source not in reply_sources for source in sources):
        fail("validation.sources must be lab-owned reply-capable addresses")
    if len(set(sources)) != len(sources):
        fail("validation.sources must be distinct")

    required = 2 if validation["mode"] == "replay" else 0 if validation["mode"] == "hot-path" else 1
    if validation["mode"] == "admission":
        if len(sources) < 2:
            fail("admission requires at least two reply-capable sources")
    elif len(sources) != required:
        fail(f"{validation['mode']} requires exactly {required} sources")

    for key in ("packets", "samples", "repeat", "rounds"):
        if key in validation:
            require_int(validation[key], f"validation.{key}", 1)
    for key in ("pace_ms", "pace_us"):
        require_int(validation.get(key, 0), f"validation.{key}", 0)

    if validation["mode"] == "budget":
        require_int(validation.get("packets"), "validation.packets", 1)
        require_bool(validation.get("expect_budget_drops"), "validation.expect_budget_drops")
    if validation["mode"] == "handshake":
        require_int(validation.get("samples"), "validation.samples", 1)
    if validation["mode"] == "hot-path":
        for key in ("repeat", "rounds"):
            require_int(validation.get(key), f"validation.{key}", 1)

    if not limiter["validate_senders"] or not traffic["echo_endpoint"]:
        fail("validation experiments require sender validation and the echo endpoint")
