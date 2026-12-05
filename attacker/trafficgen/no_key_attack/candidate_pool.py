"""Load confirmed attacker-owned chaff pools for ranking and model learning."""

import ipaddress

from no_key_attack.network_oracle import ChaffTuple


def size_list(value, pool_size):
    sizes = sorted({int(part) for part in value.split(",")})
    if not sizes or sizes[0] < 1 or sizes[-1] > pool_size:
        raise ValueError("test sizes must be within the candidate pool")
    return sizes


def source_pool(document):
    """Accept a confirmed search batch or a ranker's validated selection."""
    if document.get("schema_version") != 1:
        raise ValueError("source file must use schema version 1")

    if (document.get("status") == "complete" and
            document.get("set_confirmed") is True):
        entries = document.get("learned_set")
        config = document.get("configuration")
    elif (document.get("method") == "binary-oracle-group-testing" and
          document.get("status") == "complete"):
        entries = document.get("selected_set")
        config = document.get("oracle_settings")
        if not any(row.get("size") == len(entries or []) and
                   len(row.get("steady_state_admissions", [])) == 50 and
                   all(row["steady_state_admissions"])
                   for row in document.get("evaluations", [])):
            raise ValueError("ranked source lacks successful continuous validation")
    else:
        raise ValueError("source file has no confirmed batch")

    if not entries or not isinstance(config, dict):
        raise ValueError("source file has no tuples or configuration")
    flows = [ChaffTuple(**item) for item in entries]
    if len({flow.source for flow in flows}) != len(flows):
        raise ValueError("source file has duplicate source keys")

    network_value = config.get("candidate_network")
    if network_value is not None:
        network = ipaddress.ip_network(network_value, strict=True)
        if not isinstance(network, ipaddress.IPv4Network):
            raise ValueError("candidate network must be IPv4")
        if any(ipaddress.IPv4Address(flow.source) not in network for flow in flows):
            raise ValueError("source file contains a key outside its candidate network")
    if "chaff_port" in config and any(
            flow.destination_port != config["chaff_port"] for flow in flows):
        raise ValueError("source file contains an unexpected destination port")
    return flows, config
