"""Load, validate and expand YAML experiment definitions."""

import copy
import ipaddress
import itertools
import math
import re

import yaml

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
KEY_MODES = {"source", "flow"}
PROTOCOLS = {"udp", "tcp"}
CHAFF_MODES = {"steered", "random"}
IRQ_MATCH_MODES = {"name", "ordinal"}
VALIDATION_MODES = {"admission", "replay", "budget", "handshake", "hot-path"}
MATRIX_NAME_KEYS = {
    "limiter.map_mode": "mode",
    "limiter.entries_per_lru": "lru-entries",
    "limiter.max_entries": "max-entries",
    "limiter.validate_senders": "validate",
    "limiter.sketch_rows": "sketch-rows",
    "limiter.sketch_columns": "sketch-cols",
    "limiter.sketch_seed": "sketch-seed",
    "limiter.protpen_table_buckets": "protpen-table-buckets",
    "limiter.protpen_table_ways": "protpen-table-ways",
    "traffic.chaff": "chaff",
    "traffic.rate_pps": "tx-rate",
    "traffic.flow_seed": "seed",
    "live_contention.flows": "flows",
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
    },
    "rss": {"input_transform", "apply_equal"},
    "limiter": {
        "rate_pps",
        "burst",
        "entries_per_lru",
        "max_entries",
        "key",
        "map_mode",
        "target_source",
        "validate_senders",
        "validation_pps",
        "validation_burst",
        "validation_lifetime_seconds",
        "sketch_rows",
        "sketch_columns",
        "sketch_seed",
        "protpen_table_buckets",
        "protpen_table_ways",
        "protpen_table_seed",
        "program_variant",
    },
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
        "prediction_transform",
        "dry_run_first",
        "echo_endpoint",
        "flow_seed",
    },
    "verification": {"expect", "drain_seconds", "map_memory_budget_bytes"},
    "cleanup": {"detach"},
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
OPTIONAL_SECTIONS = {"validation", "benchmark", "live_contention"}
OPTIONAL_FIELDS = {
    "verification": {"map_memory_budget_bytes"},
    "network": {"blackhole_routes", "expected_nic", "reply_capable_sources"},
    "limiter": {
        "entries_per_lru",
        "max_entries",
        "validate_senders",
        "validation_pps",
        "validation_burst",
        "validation_lifetime_seconds",
        "sketch_rows",
        "sketch_columns",
        "sketch_seed",
        "protpen_table_buckets",
        "protpen_table_ways",
        "protpen_table_seed",
        "program_variant",
    },
    "traffic": {"deadline_ms", "prediction_transform", "echo_endpoint", "flow_seed"},
    "validation": {
        "packets",
        "samples",
        "pace_ms",
        "pace_us",
        "expect_budget_drops",
        "repeat",
        "rounds",
    },
    "benchmark": {"threads", "source_mode"},
    "live_contention": {"maximum_flow_imbalance"},
}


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


def derive_blackhole_routes(traffic):
    if traffic["key"] != "source":
        return []

    base = ipaddress.IPv4Address("10.100.0.0")
    last = int(base) + traffic["keys"]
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
    name = re.sub(r"[^A-Za-z0-9-]+", "-", str(value)).strip("-")
    return name[:120] or "trial"


def validate_trial(trial):
    unknown_sections = set(trial) - set(ALLOWED_SECTIONS)
    if unknown_sections:
        fail(f"unknown trial sections: {', '.join(sorted(unknown_sections))}")

    missing = set(ALLOWED_SECTIONS) - OPTIONAL_SECTIONS - set(trial)
    if missing:
        fail(f"missing trial sections: {', '.join(sorted(missing))}")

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

    network = trial["network"]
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

    if "expected_nic" in network:
        expected_nic = require_mapping(network["expected_nic"], "network.expected_nic")
        if set(expected_nic) != {"driver", "model", "link_speed_mbps"}:
            fail("network.expected_nic requires driver, model and link_speed_mbps")
        for key in ("driver", "model"):
            require_string(expected_nic[key], f"network.expected_nic.{key}")
        require_int(expected_nic["link_speed_mbps"], "network.expected_nic.link_speed_mbps", 1)

    rss = trial["rss"]
    if rss["input_transform"] not in TRANSFORMS:
        fail(f"rss.input_transform must be one of {sorted(TRANSFORMS)}")
    require_bool(rss["apply_equal"], "rss.apply_equal")

    limiter = trial["limiter"]
    limiter.setdefault("validate_senders", False)
    limiter.setdefault("validation_pps", 100)
    limiter.setdefault("validation_burst", 20)
    limiter.setdefault("validation_lifetime_seconds", 10)
    limiter.setdefault("sketch_rows", 0)
    limiter.setdefault("sketch_columns", 4096)
    limiter.setdefault("sketch_seed", None)
    limiter.setdefault("protpen_table_buckets", 0)
    limiter.setdefault("protpen_table_ways", 4)
    limiter.setdefault("protpen_table_seed", None)
    require_bool(limiter["validate_senders"], "limiter.validate_senders")
    require_int(limiter["validation_pps"], "limiter.validation_pps", 1, 1000000000)
    require_int(limiter["validation_burst"], "limiter.validation_burst", 1, 0xFFFFFFFF)
    require_int(
        limiter["validation_lifetime_seconds"], "limiter.validation_lifetime_seconds", 1, 3600
    )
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
    require_int(limiter["rate_pps"], "limiter.rate_pps", 1)
    require_int(limiter["burst"], "limiter.burst", 1)
    if limiter["key"] not in KEY_MODES:
        fail(f"limiter.key must be one of {sorted(KEY_MODES)}")
    if limiter["map_mode"] not in MAP_MODES:
        fail(f"limiter.map_mode must be one of {sorted(MAP_MODES)}")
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
    if "entries_per_lru" in limiter:
        require_int(limiter["entries_per_lru"], "limiter.entries_per_lru", 1, 0xFFFFFFFF)
    if "max_entries" in limiter:
        require_int(limiter["max_entries"], "limiter.max_entries", 1, 0xFFFFFFFF)
    if limiter["map_mode"] in LOCAL_LRU_MODES and "entries_per_lru" not in limiter:
        fail("local-LRU map modes require limiter.entries_per_lru")
    if limiter["map_mode"] not in LOCAL_LRU_MODES and "max_entries" not in limiter:
        fail("common-LRU and hash map modes require limiter.max_entries")
    require_ipv4(limiter["target_source"], "limiter.target_source")

    traffic = trial["traffic"]
    for key in ("destination", "source"):
        require_ipv4(traffic[key], f"traffic.{key}")
    if traffic["key"] not in KEY_MODES:
        fail(f"traffic.key must be one of {sorted(KEY_MODES)}")
    if traffic["protocol"] not in PROTOCOLS:
        fail(f"traffic.protocol must be one of {sorted(PROTOCOLS)}")
    if traffic["chaff"] not in CHAFF_MODES:
        fail(f"traffic.chaff must be one of {sorted(CHAFF_MODES)}")
    prediction_transform = traffic.get("prediction_transform")
    if prediction_transform is not None and (
        not isinstance(prediction_transform, str)
        or prediction_transform not in {"none", "symmetric-or-xor"}
    ):
        fail("traffic.prediction_transform must be none or symmetric-or-xor")
    if traffic["target_queue"] is not None:
        require_int(traffic["target_queue"], "traffic.target_queue", 0, network["queue_count"] - 1)
    for key, minimum, maximum in (
        ("keys", 1, 10223615),
        ("packets_per_key", 1, None),
        ("rate_pps", 0, 1000000000),
        ("source_port", 1, 65535),
        ("destination_port", 1, 65535),
        ("warmup_packets", 1, None),
        ("retry_packets", 1, None),
    ):
        require_int(traffic[key], f"traffic.{key}", minimum, maximum)
    require_bool(traffic["dry_run_first"], "traffic.dry_run_first")
    traffic.setdefault("echo_endpoint", False)
    traffic.setdefault("flow_seed", 1)
    require_bool(traffic["echo_endpoint"], "traffic.echo_endpoint")
    require_int(traffic["flow_seed"], "traffic.flow_seed", 0, 0xFFFFFFFF)

    if "blackhole_routes" not in network:
        network["blackhole_routes"] = derive_blackhole_routes(traffic)
    if "deadline_ms" not in traffic:
        traffic["deadline_ms"] = derive_deadline_ms(limiter["rate_pps"])

    if not isinstance(network["blackhole_routes"], list):
        fail("network.blackhole_routes must be a list")
    for route in network["blackhole_routes"]:
        require_string(route, "network.blackhole_routes entry")
        try:
            route_network = ipaddress.ip_network(route)
        except ValueError as error:
            fail(f"network.blackhole_routes entry must be a network: {error}")
        if not isinstance(route_network, ipaddress.IPv4Network):
            fail("network.blackhole_routes entries must be IPv4 networks")
    require_int(traffic["deadline_ms"], "traffic.deadline_ms", 1)

    verification = trial["verification"]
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
    require_bool(trial["cleanup"]["detach"], "cleanup.detach")

    validation = trial.get("validation")
    if validation is not None:
        if validation["mode"] not in VALIDATION_MODES:
            fail(f"validation.mode must be one of {sorted(VALIDATION_MODES)}")
        sources = validation["sources"]
        if not isinstance(sources, list) or any(source not in reply_sources for source in sources):
            fail("validation.sources must be lab-owned reply-capable addresses")
        if len(set(sources)) != len(sources):
            fail("validation.sources must be distinct")
        required = (
            2 if validation["mode"] == "replay" else 0 if validation["mode"] == "hot-path" else 1
        )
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

    if limiter["validate_senders"] and not trial["cleanup"]["detach"]:
        fail("sender-validation trials require cleanup.detach=true")

    benchmark = trial.get("benchmark")
    if benchmark is not None:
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

    live = trial.get("live_contention")
    if live is not None:
        require_int(live["flows"], "live_contention.flows", 1, 1024)
        require_int(live["packets"], "live_contention.packets", 1)
        require_int(
            live["expected_active_queues"],
            "live_contention.expected_active_queues",
            1,
            network["queue_count"],
        )
        require_fraction(
            live["minimum_received_fraction"], "live_contention.minimum_received_fraction"
        )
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

    if limiter["key"] != "source" or traffic["key"] != "source":
        fail("verified attack trials currently require source keys")
    if live is None and limiter["target_source"] != traffic["source"]:
        fail("limiter.target_source must equal traffic.source")
    if traffic["destination"] != network["victim_experiment_ip"]:
        fail("traffic.destination must equal network.victim_experiment_ip")
    if traffic["source"] != network["attacker_experiment_ip"]:
        fail("traffic.source must equal network.attacker_experiment_ip")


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
                expanded.append({"name": name, "settings": copy.deepcopy(trial)})

    return expanded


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
