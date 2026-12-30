#!/usr/bin/env python3
"""Load and validate no-key experiment definitions."""

import copy
import ipaddress
import itertools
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
from experiment_config import (
    IRQ_MATCH_MODES,
    LOCAL_LRU_MODES,
    MAP_MODES,
    MATRIX_NAME_KEYS,
    TRANSFORMS,
    deep_merge,
    dotted_get,
    dotted_set,
    safe_name,
    validate_netem,
)

WORKFLOW_MODES = {
    "direct",
    "class-model",
    "rank",
    "rank-generalization",
    "blind",
}
BASE_WORKFLOW_INTS = (
    "quiet_ms",
    "rounds",
    "max_burst",
    "initial_keys",
    "max_keys",
    "chaff_packets_per_key",
    "profile_cycles",
    "max_online_packets",
    "seed",
)
WORKFLOW_COMMON_FIELDS = (
    "seed",
    "chaff_packets_per_key",
    "max_online_packets",
)
TRIAL_SECTIONS = {"network", "rss", "limiter", "oracle", "workflow"}
# nic keeps the key the driver drew at boot, seeded sets one derived from workflow.seed
RSS_KEYS = {"nic", "seeded"}
ARM_NAME_KEYS = {
    **MATRIX_NAME_KEYS,
    "limiter.rate_pps": "rate",
    "network.queue_count": "queues",
}

PROFILE_FIELDS = {
    "quiet_ms": "quiet_ms",
    "rounds": "rounds",
    "max_burst": "max_burst",
    "initial_keys": "initial_keys",
    "max_keys": "max_keys",
    "validation_cycles": "profile_cycles",
    "max_quiet_ms": "max_quiet_ms",
}
# The calibrator's cap on the quiet period that refills the target's burst
PROFILE_DEFAULTS = {"max_quiet_ms": 30_000}
RANK_FIELDS = {
    "trials": "rank_trials",
    "subset_size": "rank_subset_size",
    "calibration_sizes": "rank_calibration_sizes",
    "calibration_repeats": "rank_calibration_repeats",
    "evaluation_sizes": "rank_evaluation_sizes",
    "prune": "rank_prune",
}
STAGE_FIELDS = {
    "direct": {"direct": {"replay_cycles": "replay_cycles"}},
    "class-model": {
        "class_model": {
            "replay_cycles": "replay_cycles",
            "bits": "class_bits",
            "first_checkpoints": "class_first_checkpoints",
        },
        "minimal": {
            "cycles": "class_minimal_cycles",
            "start_states": "class_minimal_start_states",
            "extra_keys": "class_minimal_extra_keys",
        },
        "transfer": {
            "target_ports": "transfer_target_ports",
            "screen_blocks": "transfer_screen_blocks",
            "cycles": "transfer_cycles",
        },
    },
    "rank": {
        "rank": RANK_FIELDS,
        "replay": {
            "cycles": "rank_replay_cycles",
            "start_states": "rank_replay_start_states",
            "extra_keys": "rank_replay_extra_keys",
        },
    },
    "rank-generalization": {
        "rank": RANK_FIELDS,
        "generalization": {
            "counts": "generalization_counts",
            "seeds": "generalization_seeds",
            "repeats": "generalization_repeats",
        },
    },
    "blind": {"blind": {"sizes": "blind_sizes", "trials": "blind_trials"}},
}

RANK_DEFAULTS = {
    "rank_trials": 500,
    "rank_subset_size": 0,
    "rank_calibration_repeats": 12,
    "rank_calibration_sizes": "auto",
    "rank_evaluation_sizes": "auto",
    "rank_prune": True,
}
SET_REPLAY_DEFAULTS = {
    "cycles": 1000,
    "start_states": ["flush", "single-packet-flush"],
    "extra_keys": [0, 2],
}
SET_REPLAY_START_STATES = {"flush", "single-packet-flush"}
RANK_REPLAY_DEFAULTS = {f"rank_replay_{name}": value for name, value in SET_REPLAY_DEFAULTS.items()}
CLASS_MINIMAL_DEFAULTS = {
    f"class_minimal_{name}": value for name, value in SET_REPLAY_DEFAULTS.items()
}
TRANSFER_DEFAULTS = {
    "transfer_screen_blocks": 5,
    "transfer_cycles": 1000,
}
GENERALIZATION_DEFAULTS = {
    "generalization_counts": [16, 20, 24],
    "generalization_seeds": [708, 709, 710],
    "generalization_repeats": 20,
}


def ipv4_network(value, name):
    require_string(value, name)
    try:
        network = ipaddress.ip_network(value, strict=True)
    except ValueError as error:
        fail(f"{name} must be an IPv4 network: {error}")
    if not isinstance(network, ipaddress.IPv4Network):
        fail(f"{name} must be an IPv4 network")
    return network


def validate_controller(controller):
    required = {
        "remote_repository",
        "remote_trial_root",
        "results_directory",
        "command_timeout_seconds",
        "ssh_options",
        "require_clean",
        "require_same_commit",
        "require_setup_ready",
        "build",
        "run_tests",
    }
    if set(controller) != required:
        fail(f"controller fields must be {sorted(required)}")

    for name in ("remote_repository", "remote_trial_root", "results_directory"):
        require_string(controller[name], f"controller.{name}")

    if not controller["remote_repository"].startswith("/"):
        fail("controller.remote_repository must be an absolute path")
    if not re.fullmatch(r"/tmp/[A-Za-z0-9][A-Za-z0-9._-]*", controller["remote_trial_root"]):
        fail("controller.remote_trial_root must be a direct child of /tmp")

    require_int(controller["command_timeout_seconds"], "controller.command_timeout_seconds", 30)
    options = controller["ssh_options"]
    if not isinstance(options, list) or not all(isinstance(item, str) for item in options):
        fail("controller.ssh_options must be a list of strings")

    for name in (
        "require_clean",
        "require_same_commit",
        "require_setup_ready",
        "build",
        "run_tests",
    ):
        require_bool(controller[name], f"controller.{name}")


def validate_affinity(network):
    affinity = require_mapping(network["irq_affinity"], "network.irq_affinity")
    allowed = {"enabled", "match_mode", "name_pattern", "cpus"}
    if not {"enabled", "name_pattern", "cpus"} <= set(affinity) or not set(affinity) <= allowed:
        fail("network.irq_affinity requires enabled, name_pattern and cpus")

    require_bool(affinity["enabled"], "network.irq_affinity.enabled")
    require_string(affinity["name_pattern"], "network.irq_affinity.name_pattern")
    affinity.setdefault("match_mode", "name")

    if affinity["match_mode"] not in IRQ_MATCH_MODES:
        fail(f"network.irq_affinity.match_mode must be one of {sorted(IRQ_MATCH_MODES)}")
    if affinity["match_mode"] == "name" and "{queue}" not in affinity["name_pattern"]:
        fail("network.irq_affinity.name_pattern must contain {queue}")
    if affinity["match_mode"] == "ordinal" and "{queue}" in affinity["name_pattern"]:
        fail("ordinal IRQ matching must not use {queue}")

    cpus = affinity["cpus"]
    if not isinstance(cpus, list):
        fail("network.irq_affinity.cpus must be a list")
    if affinity["enabled"] and len(cpus) != network["queue_count"]:
        fail("network.irq_affinity.cpus must contain one CPU per queue")
    if affinity["enabled"] and len(set(cpus)) != len(cpus):
        fail("network.irq_affinity.cpus must contain distinct CPUs")

    for cpu in cpus:
        require_int(cpu, "network.irq_affinity CPU", 0)


def validate_network(network):
    required = {
        "victim_experiment_ip",
        "attacker_experiment_ip",
        "queue_count",
        "stop_irqbalance",
        "disable_rps",
        "allow_queue_reconfiguration",
        "irq_affinity",
        "blackhole_routes",
    }
    if not required <= set(network) or not set(network) <= required | {"expected_nic", "netem"}:
        fail(f"network requires {sorted(required)} and optional expected_nic and netem")

    victim = require_ipv4(network["victim_experiment_ip"], "network.victim_experiment_ip")
    attacker = require_ipv4(network["attacker_experiment_ip"], "network.attacker_experiment_ip")
    if victim == attacker:
        fail("victim and attacker experiment addresses must differ")

    require_int(network["queue_count"], "network.queue_count", 1, 64)
    for name in ("stop_irqbalance", "disable_rps", "allow_queue_reconfiguration"):
        require_bool(network[name], f"network.{name}")
    validate_affinity(network)

    routes = network["blackhole_routes"]
    if not isinstance(routes, list) or not all(isinstance(route, str) for route in routes):
        fail("network.blackhole_routes must be a list of strings")
    if len(routes) != len(set(routes)):
        fail("network.blackhole_routes must not contain duplicates")

    if "expected_nic" in network:
        expected = require_mapping(network["expected_nic"], "network.expected_nic")
        if set(expected) != {"driver", "model", "link_speed_mbps"}:
            fail("network.expected_nic requires driver, model and link_speed_mbps")
        require_string(expected["driver"], "network.expected_nic.driver")
        require_string(expected["model"], "network.expected_nic.model")
        require_int(expected["link_speed_mbps"], "network.expected_nic.link_speed_mbps", 1)

    if "netem" in network:
        validate_netem(network["netem"])


def validate_limiter(limiter, network):
    base = {"rate_pps", "burst", "key", "map_mode", "target_source"}
    capacity = "entries_per_lru" if limiter.get("map_mode") in LOCAL_LRU_MODES else "max_entries"
    if set(limiter) != base | {capacity}:
        fail(f"limiter fields for {limiter.get('map_mode')} must be {sorted(base | {capacity})}")

    for name in ("rate_pps", "burst", capacity):
        require_int(limiter[name], f"limiter.{name}", 1)

    if limiter["map_mode"] not in MAP_MODES:
        fail(f"limiter.map_mode must be one of {sorted(MAP_MODES)}")
    if limiter["key"] != "source":
        fail("no-key workflow requires source-address limiter keys")

    require_ipv4(limiter["target_source"], "limiter.target_source")
    if limiter["target_source"] != network["attacker_experiment_ip"]:
        fail("no-key workflow requires the attacker's own source-key flow")


def validate_positive_list(workflow, name):
    values = workflow[name]
    if (
        not isinstance(values, list)
        or not values
        or any(
            isinstance(value, bool) or not isinstance(value, int) or value < 1 for value in values
        )
    ):
        fail(f"workflow.{name} must be a nonempty list of positive integers")
    if len(set(values)) != len(values):
        fail(f"workflow.{name} must not contain duplicates")


def validate_size_list(workflow, name):
    validate_positive_list(workflow, name)
    if max(workflow[name]) >= workflow["initial_keys"]:
        fail(f"workflow.{name} must be smaller than workflow.initial_keys")


def validate_size_spec(workflow, name):
    if workflow[name] == "auto":
        return
    validate_size_list(workflow, name)


def validate_transfer(workflow):
    for name, value in TRANSFER_DEFAULTS.items():
        workflow.setdefault(name, value)
        require_int(workflow[name], f"workflow.{name}", 1)

    ports = workflow.get("transfer_target_ports")
    if not isinstance(ports, list) or not ports:
        fail("workflow.transfer.target_ports must be a nonempty list")
    for port in ports:
        require_int(port, "workflow.transfer.target_ports entry", 1, 65535)
    if len(set(ports)) != len(ports):
        fail("workflow.transfer.target_ports must not contain duplicates")


def validate_set_replay(workflow, prefix):
    for name, value in SET_REPLAY_DEFAULTS.items():
        workflow.setdefault(f"{prefix}_{name}", copy.deepcopy(value))

    require_int(workflow[f"{prefix}_cycles"], f"workflow.{prefix}_cycles", 1)
    states = workflow[f"{prefix}_start_states"]
    if (
        not isinstance(states, list)
        or not states
        or any(not isinstance(state, str) for state in states)
        or not set(states) <= SET_REPLAY_START_STATES
        or len(set(states)) != len(states)
    ):
        fail(
            f"workflow.{prefix}_start_states must be distinct values from "
            f"{sorted(SET_REPLAY_START_STATES)}"
        )

    extras = workflow[f"{prefix}_extra_keys"]
    if not isinstance(extras, list) or not extras:
        fail(f"workflow.{prefix}_extra_keys must be a nonempty list")
    for extra in extras:
        require_int(extra, f"workflow.{prefix}_extra_keys entry", 0)
    if len(set(extras)) != len(extras):
        fail(f"workflow.{prefix}_extra_keys must not contain duplicates")


def flatten_section(workflow, section, fields, *, required=()):
    values = require_mapping(workflow[section], f"workflow.{section}")
    if not set(values) <= set(fields):
        fail(f"invalid workflow.{section} fields")
    if not set(required) <= set(values):
        fail(f"workflow.{section} requires {sorted(required)}")

    return {
        internal: values[external] for external, internal in fields.items() if external in values
    }


def normalize_workflow(workflow):
    mode = workflow.get("mode")
    if mode not in WORKFLOW_MODES:
        fail(f"workflow.mode must be one of {sorted(WORKFLOW_MODES)}")

    sections = STAGE_FIELDS[mode]
    expected = {"mode", *WORKFLOW_COMMON_FIELDS, "profile", *sections}
    if set(workflow) != expected:
        fail(f"workflow fields for {mode} must be {sorted(expected)}")

    normalized = {"mode": mode}
    for name in WORKFLOW_COMMON_FIELDS:
        normalized[name] = workflow[name]
    required = set(PROFILE_FIELDS) - set(PROFILE_DEFAULTS)
    normalized.update(flatten_section(workflow, "profile", PROFILE_FIELDS, required=required))

    for section, fields in sections.items():
        normalized.update(flatten_section(workflow, section, fields))

    return normalized


def validate_workflow(workflow):
    mode = workflow.get("mode")
    if mode not in WORKFLOW_MODES:
        fail(f"workflow.mode must be one of {sorted(WORKFLOW_MODES)}")

    base_fields = {"mode", *BASE_WORKFLOW_INTS}
    allowed_fields = base_fields | set(PROFILE_DEFAULTS)
    if mode in {"direct", "class-model"}:
        allowed_fields.add("replay_cycles")
    if mode == "class-model":
        allowed_fields.update(TRANSFER_DEFAULTS)
        allowed_fields.update(CLASS_MINIMAL_DEFAULTS)
        allowed_fields.add("transfer_target_ports")
        allowed_fields.update(("class_bits", "class_first_checkpoints"))
    if mode in {"rank", "rank-generalization"}:
        allowed_fields.update(RANK_DEFAULTS)
    if mode == "rank":
        allowed_fields.update(RANK_REPLAY_DEFAULTS)
    if mode == "blind":
        allowed_fields.update(("blind_sizes", "blind_trials"))
    if mode == "rank-generalization":
        allowed_fields.update(GENERALIZATION_DEFAULTS)
    if not base_fields <= set(workflow) or not set(workflow) <= allowed_fields:
        fail(f"invalid workflow fields for {mode}")

    for name in BASE_WORKFLOW_INTS:
        require_int(workflow.get(name), f"workflow.{name}", 1)

    for name, value in PROFILE_DEFAULTS.items():
        workflow.setdefault(name, value)
        require_int(workflow[name], f"workflow.{name}", 1)
    if workflow["quiet_ms"] > workflow["max_quiet_ms"]:
        fail("workflow.quiet_ms must not exceed workflow.max_quiet_ms")
    if workflow["rounds"] < 2:
        fail("workflow.rounds must be at least two")
    if workflow["max_keys"] < workflow["initial_keys"]:
        fail("workflow.max_keys must not be smaller than workflow.initial_keys")
    if mode in {"direct", "class-model"}:
        require_int(workflow.get("replay_cycles"), "workflow.replay_cycles", 1)
    if mode == "class-model" and workflow["initial_keys"] < 112:
        fail("class-model learning requires at least 112 initial keys")
    if mode == "class-model":
        if "class_bits" in workflow:
            require_int(workflow["class_bits"], "workflow.class_model.bits", 1, 4)
        if "class_first_checkpoints" in workflow:
            validate_positive_list(workflow, "class_first_checkpoints")
        validate_set_replay(workflow, "class_minimal")
        validate_transfer(workflow)

    if mode in {"rank", "rank-generalization"}:
        for name, value in RANK_DEFAULTS.items():
            workflow.setdefault(name, copy.deepcopy(value))
        for name in ("rank_trials", "rank_calibration_repeats"):
            require_int(workflow[name], f"workflow.{name}", 1)
        require_int(workflow["rank_subset_size"], "workflow.rank_subset_size", 0)
        if workflow["rank_subset_size"] >= workflow["initial_keys"]:
            fail("workflow.rank_subset_size must be smaller than workflow.initial_keys")
        validate_size_spec(workflow, "rank_calibration_sizes")
        validate_size_spec(workflow, "rank_evaluation_sizes")
        require_bool(workflow["rank_prune"], "workflow.rank_prune")

    if mode == "rank":
        validate_set_replay(workflow, "rank_replay")

    if mode == "blind":
        sizes = workflow.get("blind_sizes")
        if (
            not isinstance(sizes, list)
            or not sizes
            or any(
                isinstance(size, bool) or not isinstance(size, int) or size < 1 for size in sizes
            )
        ):
            fail("workflow.blind_sizes must be a nonempty list of positive integers")
        if len(set(sizes)) != len(sizes):
            fail("workflow.blind_sizes must not contain duplicates")

        require_int(workflow.get("blind_trials"), "workflow.blind_trials", 1)

    if mode == "rank-generalization":
        for name, value in GENERALIZATION_DEFAULTS.items():
            workflow.setdefault(name, copy.deepcopy(value))
        validate_positive_list(workflow, "generalization_counts")
        validate_positive_list(workflow, "generalization_seeds")
        require_int(
            workflow["generalization_repeats"],
            "workflow.generalization_repeats",
            1,
        )


def validate_document(document):
    """Validate and normalize the settings of one trial."""
    required = {"controller", *TRIAL_SECTIONS}
    if set(document) != required | {"version"}:
        fail(f"configuration sections must be {sorted(required)}")

    for name in required:
        require_mapping(document[name], name)

    document["workflow"] = normalize_workflow(document["workflow"])

    validate_controller(document["controller"])
    validate_network(document["network"])
    validate_limiter(document["limiter"], document["network"])
    validate_workflow(document["workflow"])

    rss = document["rss"]
    rss.setdefault("key", "nic")
    if set(rss) != {"input_transform", "apply_equal", "key"}:
        fail("rss takes input_transform, apply_equal and optionally key")
    if rss["key"] not in RSS_KEYS:
        fail(f"rss.key must be one of {sorted(RSS_KEYS)}")
    if rss["input_transform"] not in TRANSFORMS:
        fail(f"rss.input_transform must be one of {sorted(TRANSFORMS)}")
    if rss["apply_equal"] is not True:
        fail("rss.apply_equal must be true for no-key trials")

    oracle = document["oracle"]
    required_oracle = {
        "interface",
        "source_port",
        "destination_port",
        "chaff_port",
        "candidate_network",
        "flush_network",
    }
    if set(oracle) != required_oracle:
        fail(f"oracle fields must be {sorted(required_oracle)}")

    require_string(oracle["interface"], "oracle.interface")
    for name in ("source_port", "destination_port", "chaff_port"):
        require_int(oracle[name], f"oracle.{name}", 1, 65535)
    if oracle["destination_port"] == oracle["chaff_port"]:
        fail("oracle destination and chaff ports must differ")

    candidate = ipv4_network(oracle["candidate_network"], "oracle.candidate_network")
    flush = ipv4_network(oracle["flush_network"], "oracle.flush_network")
    endpoints = {
        ipaddress.IPv4Address(document["network"]["victim_experiment_ip"]),
        ipaddress.IPv4Address(document["network"]["attacker_experiment_ip"]),
    }
    if candidate.overlaps(flush) or any(
        address in pool for address in endpoints for pool in (candidate, flush)
    ):
        fail("oracle source pools must be disjoint from each other and the endpoints")

    if set(document["network"]["blackhole_routes"]) != {str(candidate), str(flush)}:
        fail("network.blackhole_routes must exactly cover the oracle source pools")

    # The network and broadcast addresses cannot be sources
    candidate_hosts = candidate.num_addresses - 2
    if document["workflow"]["max_keys"] > candidate_hosts:
        fail("workflow.max_keys exceeds the candidate source pool")
    if (
        document["workflow"]["mode"] == "blind"
        and max(document["workflow"]["blind_sizes"]) > candidate_hosts
    ):
        fail("workflow.blind_sizes exceeds the candidate source pool")
    if document["workflow"]["mode"] == "rank-generalization":
        workflow = document["workflow"]
        holdout_sources = sum(workflow["generalization_counts"]) * len(
            workflow["generalization_seeds"]
        )
        if workflow["initial_keys"] + holdout_sources > candidate_hosts:
            fail("rank-generalization sources exceed the candidate source pool")
    if (
        document["workflow"]["mode"] == "class-model"
        and oracle["source_port"] in document["workflow"]["transfer_target_ports"]
    ):
        fail("workflow.transfer.target_ports must differ from oracle.source_port")
    if 2 * document["workflow"]["max_keys"] > flush.num_addresses - 2:
        fail("oracle.flush_network must hold twice workflow.max_keys")

    if document["workflow"]["mode"] != "direct" and candidate.prefixlen != 16:
        fail("non-direct workflows require a /16 candidate network")

    return document


def drop_nulls(mapping):
    """Remove null values, so an override can delete a default such as entries_per_lru."""
    return {
        key: drop_nulls(value) if isinstance(value, dict) else value
        for key, value in mapping.items()
        if value is not None
    }


def experiment_runs(document, index, experiment):
    """Return one validated run per matrix combination of an experiment."""
    experiment = require_mapping(experiment, f"experiments[{index}]")
    if not {"name"} <= set(experiment) <= {"name", "overrides", "matrix"}:
        fail(f"experiments[{index}] requires a name and accepts overrides and matrix")
    require_string(experiment["name"], f"experiments[{index}].name")

    overrides = require_mapping(experiment.get("overrides", {}), f"experiments[{index}].overrides")
    base = drop_nulls(deep_merge(document["defaults"], overrides))
    if set(base) != TRIAL_SECTIONS:
        fail(f"defaults and overrides may only hold {sorted(TRIAL_SECTIONS)}")

    matrix = require_mapping(experiment.get("matrix", {}), f"experiments[{index}].matrix")
    for path, values in matrix.items():
        dotted_get(base, path)
        if not isinstance(values, list) or not values:
            fail(f"matrix value for {path} must be a nonempty list")

    runs = []
    for combination in itertools.product(*matrix.values()):
        trial = copy.deepcopy(base)
        labels = []
        for path, value in zip(matrix, combination):
            dotted_set(trial, path, value)
            # Seeds repeat an arm, so they name the trial and not the arm
            if path != "workflow.seed":
                labels.append(f"{ARM_NAME_KEYS.get(path, safe_name(path))}-{safe_name(value)}")

        settings = {"version": 1, "controller": copy.deepcopy(document["controller"]), **trial}
        arm = "_".join([safe_name(experiment["name"]), *labels])[:80].rstrip("-_")
        runs.append({"arm": arm, "settings": validate_document(settings)})

    return runs


def load_no_key_runs(path):
    """Return the validated runs of a configuration, one per arm and seed.

    A flat configuration is one run named after its mode. A configuration with defaults and
    experiments runs every matrix combination of every experiment.
    """
    document = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(document, dict) or document.get("version") != 1:
        fail("expected a version 1 no-key configuration")
    if "experiments" not in document:
        settings = validate_document(document)
        return [{"arm": settings["workflow"]["mode"], "settings": settings}]

    if set(document) != {"version", "controller", "defaults", "experiments"}:
        fail("matrix configurations require version, controller, defaults and experiments")
    require_mapping(document["controller"], "controller")
    require_mapping(document["defaults"], "defaults")
    experiments = document["experiments"]
    if not isinstance(experiments, list) or not experiments:
        fail("experiments must be a nonempty list")

    runs = []
    for index, experiment in enumerate(experiments):
        runs.extend(experiment_runs(document, index, experiment))

    trials = [(run["arm"], run["settings"]["workflow"]["seed"]) for run in runs]
    if len(set(trials)) != len(trials):
        fail("experiments must not repeat an arm with the same seed")

    return runs
