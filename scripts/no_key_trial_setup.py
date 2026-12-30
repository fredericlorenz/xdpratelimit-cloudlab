"""Build remote commands for no-key experiment stages."""

STAGE_FILES = {
    "profile": ("oracle-profile.json", "working-set.json"),
    "direct": ("direct-replay.json",),
    "rank": ("rank-result.json",),
    "rank-replay": ("rank-replay.json",),
    "blind": ("blind-sweep.json",),
    "class-model": (
        "class-model-result.json",
        "rss-class-model.json",
        "class-model-schedule.json",
    ),
    "class-model-replay": ("class-model-replay.json",),
    "class-minimal": ("class-minimal.json",),
    "class-transfer": ("class-transfer.json",),
    "rank-generalization": ("rank-generalization.json",),
}

WORKFLOW_STAGES = {
    "direct": ("profile", "direct"),
    "rank": ("profile", "rank", "rank-replay"),
    "blind": ("profile", "blind"),
    "class-model": (
        "profile",
        "class-model",
        "class-model-replay",
        "class-minimal",
        "class-transfer",
    ),
    "rank-generalization": ("profile", "rank", "rank-generalization"),
}


def size_argument(value):
    return value if value == "auto" else ",".join(map(str, value))


def executable(config):
    controller = config["controller"]
    timeout = controller["command_timeout_seconds"] - 15
    entrypoint = f"{controller['remote_repository']}/attacker/trafficgen/no_key.py"

    return [
        "sudo",
        "timeout",
        "--signal=TERM",
        "--kill-after=5s",
        f"{timeout}s",
        "python3",
        entrypoint,
    ]


def profile_command(config, remote_directory):
    network = config["network"]
    oracle = config["oracle"]
    workflow = config["workflow"]

    return executable(config) + [
        "profile",
        "--probe-eviction",
        "--interface",
        oracle["interface"],
        "--source",
        network["attacker_experiment_ip"],
        "--destination",
        network["victim_experiment_ip"],
        "--source-port",
        oracle["source_port"],
        "--destination-port",
        oracle["destination_port"],
        "--chaff-port",
        oracle["chaff_port"],
        "--candidate-network",
        oracle["candidate_network"],
        "--flush-network",
        oracle["flush_network"],
        "--chaff-packets-per-key",
        workflow["chaff_packets_per_key"],
        "--max-online-packets",
        workflow["max_online_packets"],
        "--quiet-ms",
        workflow["quiet_ms"],
        "--max-quiet-ms",
        workflow["max_quiet_ms"],
        "--rounds",
        workflow["rounds"],
        "--max-burst",
        workflow["max_burst"],
        "--initial-keys",
        workflow["initial_keys"],
        "--max-keys",
        workflow["max_keys"],
        "--candidate-seed",
        workflow["seed"],
        "--validation-cycles",
        workflow["profile_cycles"],
        "--set-output",
        f"{remote_directory}/working-set.json",
        "--output",
        f"{remote_directory}/oracle-profile.json",
    ]


def direct_command(config, remote_directory):
    workflow = config["workflow"]

    return executable(config) + [
        "direct",
        "replay",
        "--oracle-profile",
        f"{remote_directory}/oracle-profile.json",
        "--candidate-network",
        config["oracle"]["candidate_network"],
        "--set-file",
        f"{remote_directory}/working-set.json",
        "--cycles",
        workflow["replay_cycles"],
        "--output",
        f"{remote_directory}/direct-replay.json",
    ]


def rank_command(config, remote_directory):
    workflow = config["workflow"]
    pruning = [] if workflow["rank_prune"] else ["--no-prune"]

    return executable(config) + [
        "rank",
        "--oracle-profile",
        f"{remote_directory}/oracle-profile.json",
        "--source-file",
        f"{remote_directory}/working-set.json",
        "--train",
        workflow["rank_trials"],
        "--subset-size",
        workflow["rank_subset_size"],
        "--calibration-sizes",
        size_argument(workflow["rank_calibration_sizes"]),
        "--calibration-repeats",
        workflow["rank_calibration_repeats"],
        "--evaluation-sizes",
        size_argument(workflow["rank_evaluation_sizes"]),
        "--seed",
        workflow["seed"],
        "--output",
        f"{remote_directory}/rank-result.json",
        *pruning,
    ]


def rank_replay_command(config, remote_directory):
    workflow = config["workflow"]
    command = executable(config) + [
        "replay-rank",
        "--oracle-profile",
        f"{remote_directory}/oracle-profile.json",
        "--rank-result",
        f"{remote_directory}/rank-result.json",
        "--source-file",
        f"{remote_directory}/working-set.json",
        "--cycles",
        workflow["rank_replay_cycles"],
        "--output",
        f"{remote_directory}/rank-replay.json",
    ]

    for state in workflow["rank_replay_start_states"]:
        command.extend(("--start-state", state))
    for extra in workflow["rank_replay_extra_keys"]:
        command.extend(("--extra-keys", extra))

    return command


def blind_command(config, remote_directory):
    oracle = config["oracle"]
    workflow = config["workflow"]
    command = executable(config) + [
        "blind-sweep",
        "--oracle-profile",
        f"{remote_directory}/oracle-profile.json",
        "--source-network",
        oracle["candidate_network"],
        "--trials",
        workflow["blind_trials"],
        "--seed",
        workflow["seed"],
        "--output",
        f"{remote_directory}/blind-sweep.json",
    ]

    for size in workflow["blind_sizes"]:
        command.extend(("--count", size))

    return command


def class_model_command(config, remote_directory):
    oracle = config["oracle"]
    workflow = config["workflow"]
    command = executable(config) + [
        "learn-class-model",
        "--oracle-profile",
        f"{remote_directory}/oracle-profile.json",
        "--source-file",
        f"{remote_directory}/working-set.json",
        "--source-network",
        oracle["candidate_network"],
        "--max-online-packets",
        workflow["max_online_packets"],
        "--seed",
        workflow["seed"],
        "--output",
        f"{remote_directory}/class-model-result.json",
        "--model-output",
        f"{remote_directory}/rss-class-model.json",
        "--schedule-output",
        f"{remote_directory}/class-model-schedule.json",
    ]
    if "class_bits" in workflow:
        command.extend(("--class-bits", workflow["class_bits"]))
    if "class_first_checkpoints" in workflow:
        points = ",".join(map(str, workflow["class_first_checkpoints"]))
        command.extend(("--first-checkpoints", points))

    return command


def class_model_replay_command(config, remote_directory):
    workflow = config["workflow"]

    return executable(config) + [
        "replay-schedule",
        "--oracle-profile",
        f"{remote_directory}/oracle-profile.json",
        "--sequence-file",
        f"{remote_directory}/class-model-schedule.json",
        "--cycles",
        workflow["replay_cycles"],
        "--output",
        f"{remote_directory}/class-model-replay.json",
    ]


def class_minimal_command(config, remote_directory):
    workflow = config["workflow"]
    command = executable(config) + [
        "minimize-class-model",
        "--oracle-profile",
        f"{remote_directory}/oracle-profile.json",
        "--model",
        f"{remote_directory}/rss-class-model.json",
        "--cycles",
        workflow["class_minimal_cycles"],
        "--seed",
        workflow["seed"],
        "--output",
        f"{remote_directory}/class-minimal.json",
    ]

    for state in workflow["class_minimal_start_states"]:
        command.extend(("--start-state", state))
    for extra in workflow["class_minimal_extra_keys"]:
        command.extend(("--extra-keys", extra))

    return command


def class_transfer_command(config, remote_directory):
    workflow = config["workflow"]
    command = executable(config) + [
        "transfer-class-model",
        "--oracle-profile",
        f"{remote_directory}/oracle-profile.json",
        "--model",
        f"{remote_directory}/rss-class-model.json",
        "--minimal-result",
        f"{remote_directory}/class-minimal.json",
        "--screen-blocks",
        workflow["transfer_screen_blocks"],
        "--cycles",
        workflow["transfer_cycles"],
        "--seed",
        workflow["seed"],
        "--output",
        f"{remote_directory}/class-transfer.json",
    ]

    for port in workflow["transfer_target_ports"]:
        command.extend(("--target-port", port))

    return command


def rank_generalization_command(config, remote_directory):
    oracle = config["oracle"]
    workflow = config["workflow"]
    command = executable(config) + [
        "validate-rank-generalization",
        "--oracle-profile",
        f"{remote_directory}/oracle-profile.json",
        "--rank-result",
        f"{remote_directory}/rank-result.json",
        "--source-network",
        oracle["candidate_network"],
        "--repeats",
        workflow["generalization_repeats"],
        "--seed",
        workflow["seed"],
        "--output",
        f"{remote_directory}/rank-generalization.json",
    ]

    for count in workflow["generalization_counts"]:
        command.extend(("--count", count))
    for seed in workflow["generalization_seeds"]:
        command.extend(("--holdout-seed", seed))

    return command


STAGE_COMMANDS = {
    "profile": profile_command,
    "direct": direct_command,
    "rank": rank_command,
    "rank-replay": rank_replay_command,
    "blind": blind_command,
    "class-model": class_model_command,
    "class-model-replay": class_model_replay_command,
    "class-minimal": class_minimal_command,
    "class-transfer": class_transfer_command,
    "rank-generalization": rank_generalization_command,
}


def command_for_stage(config, remote_directory, stage):
    try:
        builder = STAGE_COMMANDS[stage]
    except KeyError as error:
        raise ValueError(f"unknown no-key stage: {stage}") from error

    return builder(config, remote_directory)
