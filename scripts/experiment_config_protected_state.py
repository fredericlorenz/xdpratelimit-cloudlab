"""Validate penalty-sketch and protected penalty table trial settings."""

from config_checks import fail, require_fraction, require_int

PROTECTED_STATE_MATRIX_NAME_KEYS = {
    "limiter.sketch_rows": "sketch-rows",
    "limiter.sketch_columns": "sketch-cols",
    "limiter.sketch_seed": "sketch-seed",
    "limiter.protpen_table_buckets": "protpen-table-buckets",
    "limiter.protpen_table_ways": "protpen-table-ways",
    "live_contention.flows": "flows",
}

# Protected-state limiter options are all optional
PROTECTED_STATE_LIMITER_FIELDS = {
    "sketch_rows",
    "sketch_columns",
    "sketch_seed",
    "protpen_table_buckets",
    "protpen_table_ways",
    "protpen_table_seed",
    "program_variant",
}

PROTECTED_STATE_SECTIONS = {
    "benchmark": {"kind", "repeat", "rounds", "threads", "source_mode"},
    "live_contention": {
        "flows",
        "packets",
        "expected_active_queues",
        "minimum_received_fraction",
        "maximum_background_packets",
        "maximum_flow_imbalance",
    },
}

PROTECTED_STATE_OPTIONAL_FIELDS = {
    "benchmark": {"threads", "source_mode"},
    "live_contention": {"maximum_flow_imbalance"},
}


def validate_protected_state_limiter(limiter):
    limiter.setdefault("sketch_rows", 0)
    limiter.setdefault("sketch_columns", 4096)
    limiter.setdefault("sketch_seed", None)
    limiter.setdefault("protpen_table_buckets", 0)
    limiter.setdefault("protpen_table_ways", 4)
    limiter.setdefault("protpen_table_seed", None)

    require_int(limiter["protpen_table_buckets"], "limiter.protpen_table_buckets", 0, 65536)
    require_int(limiter["protpen_table_ways"], "limiter.protpen_table_ways", 1, 8)
    if limiter["protpen_table_buckets"] and (
        limiter["protpen_table_buckets"] & (limiter["protpen_table_buckets"] - 1)
        or limiter["key"] != "source"
        or limiter["map_mode"] != "shared-local"
    ):
        fail(
            "protected penalty table requires source keys, shared-local mode, "
            "and a power-of-two bucket count"
        )

    if limiter["protpen_table_seed"] is not None:
        require_int(
            limiter["protpen_table_seed"], "limiter.protpen_table_seed", 0, 0xFFFFFFFFFFFFFFFF
        )
        if not limiter["protpen_table_buckets"]:
            fail("limiter.protpen_table_seed requires a nonzero limiter.protpen_table_buckets")

    require_int(limiter["sketch_rows"], "limiter.sketch_rows", 0, 4)
    require_int(limiter["sketch_columns"], "limiter.sketch_columns", 16, 65536)
    if limiter["sketch_columns"] & (limiter["sketch_columns"] - 1):
        fail("limiter.sketch_columns must be a power of two")
    if limiter["sketch_seed"] is not None:
        require_int(limiter["sketch_seed"], "limiter.sketch_seed", 0, 0xFFFFFFFFFFFFFFFF)
        if not limiter["sketch_rows"]:
            fail("limiter.sketch_seed requires a nonzero limiter.sketch_rows")

    if limiter["sketch_rows"] and (
        limiter["key"] != "source" or limiter["map_mode"] != "shared-local"
    ):
        fail("penalty sketch requires source keys and shared-local map mode")
    if limiter["sketch_rows"] and limiter["protpen_table_buckets"]:
        fail("penalty sketch and protected penalty table are mutually exclusive")

    limiter.setdefault("program_variant", "sketch" if limiter["sketch_rows"] else "table")
    if limiter["program_variant"] not in ("table", "sketch"):
        fail("limiter.program_variant must be table or sketch")
    if (limiter["sketch_rows"] and limiter["program_variant"] != "sketch") or (
        limiter["protpen_table_buckets"] and limiter["program_variant"] != "table"
    ):
        fail("limiter.program_variant conflicts with the enabled penalty mode")


def validate_benchmark(benchmark, validation, limiter, traffic):
    if benchmark["kind"] not in ("sketch-hot-path", "sketch-contention"):
        fail("benchmark.kind must be sketch-hot-path or sketch-contention")
    require_int(benchmark["repeat"], "benchmark.repeat", 1, 0x7FFFFFFF)
    require_int(benchmark["rounds"], "benchmark.rounds", 1, 100)

    if (
        validation is not None
        or not limiter["sketch_rows"]
        or limiter["validate_senders"]
        or traffic["echo_endpoint"]
    ):
        fail("sketch hot-path benchmark requires the sketch alone")
    if limiter["sketch_seed"] != 1:
        fail("sketch benchmarks use fixed limiter.sketch_seed=1")

    if benchmark["kind"] == "sketch-contention":
        require_int(benchmark.get("threads"), "benchmark.threads", 1, 32)
        if benchmark.get("source_mode") not in ("shared", "separate"):
            fail("benchmark.source_mode must be shared or separate")
    elif "threads" in benchmark or "source_mode" in benchmark:
        fail("threads and source_mode require sketch-contention")


def validate_live_contention(live, network, limiter, traffic, validation, benchmark):
    require_int(live["flows"], "live_contention.flows", 1, 1024)
    require_int(live["packets"], "live_contention.packets", 1)
    require_int(
        live["expected_active_queues"],
        "live_contention.expected_active_queues",
        1,
        network["queue_count"],
    )

    require_fraction(live["minimum_received_fraction"], "live_contention.minimum_received_fraction")
    require_int(
        live["maximum_background_packets"],
        "live_contention.maximum_background_packets",
        0,
        1000000,
    )

    if "maximum_flow_imbalance" in live:
        require_int(
            live["maximum_flow_imbalance"],
            "live_contention.maximum_flow_imbalance",
            0,
            live["flows"],
        )
    if live["packets"] % live["flows"]:
        fail("live_contention.packets must be divisible by live_contention.flows")

    if traffic["protocol"] != "udp" or traffic["rate_pps"] == 0:
        fail("live contention requires paced UDP traffic")
    if traffic["key"] != "source" or limiter["key"] != "source":
        fail("live contention requires one shared source-address key")
    if limiter["map_mode"] != "shared-local" or limiter["validate_senders"]:
        fail("live contention requires unvalidated shared-local state")
    if validation is not None or benchmark is not None or traffic["echo_endpoint"]:
        fail("live contention cannot be combined with validation or synthetic benchmarks")
    if limiter["target_source"] == traffic["source"]:
        fail("live contention must not enable per-packet target auditing")
