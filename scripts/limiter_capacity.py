#!/usr/bin/env python3
"""Resolve configured limiter capacity into the BPF map size."""

from experiment_config import LOCAL_LRU_MODES
from trial_remote import TrialError


def resolve_capacity(settings, possible_cpus):
    limiter = settings["limiter"]
    map_mode = limiter["map_mode"]
    affinity = settings["network"]["irq_affinity"]
    active_cpus = sorted(set(affinity["cpus"])) if affinity["enabled"] else None

    if map_mode in LOCAL_LRU_MODES:
        entries_per_lru = limiter["entries_per_lru"]
        max_entries = entries_per_lru * possible_cpus
        if max_entries > 0xffffffff:
            raise TrialError("derived map capacity exceeds the BPF 32-bit limit")
        effective = entries_per_lru * len(active_cpus) if active_cpus is not None else None
        return {
            "unit": "entries-per-cpu-lru",
            "requested_entries_per_lru": entries_per_lru,
            "possible_cpus": possible_cpus,
            "configured_active_cpus": active_cpus,
            "derived_max_entries": max_entries,
            "effective_active_capacity": effective,
        }

    max_entries = limiter["max_entries"]
    return {
        "unit": "max-entries",
        "requested_max_entries": max_entries,
        "possible_cpus": possible_cpus,
        "configured_active_cpus": active_cpus,
        "derived_max_entries": max_entries,
        "effective_active_capacity": max_entries,
    }
