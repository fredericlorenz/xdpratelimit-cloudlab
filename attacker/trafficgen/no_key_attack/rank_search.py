"""Select calibration and evaluation sizes for admission-based candidate ranking."""


AUTO = "auto"


def size_spec(value, pool_size):
    """Return explicit sizes, or ``None`` for an adaptive search."""
    if value.strip().lower() == AUTO:
        return None
    sizes = sorted({int(part) for part in value.split(",")})
    if not sizes or sizes[0] < 1 or sizes[-1] > pool_size:
        raise ValueError("test sizes must be within the candidate pool")
    return sizes


def adaptive_calibration(pool_size, repeats, measure):
    """Bracket the random-batch transition and refine it to one key."""
    if pool_size < 2 or repeats < 1:
        raise ValueError("adaptive calibration needs a nontrivial candidate pool")

    threshold = (repeats + 1) // 2
    outcomes = {}

    def observe(size):
        if size not in outcomes:
            measured = list(measure(size))
            if len(measured) != repeats or any(type(value) is not bool
                                               for value in measured):
                raise ValueError("calibration returned invalid observations")
            outcomes[size] = measured
        return sum(outcomes[size]) >= threshold

    lower = 0
    upper = 1
    while upper < pool_size and not observe(upper):
        lower = upper
        upper = min(upper * 2, pool_size - 1)
        if upper == lower:
            break
    if upper >= pool_size or not observe(upper):
        raise RuntimeError("no random-batch transition below the full pool")

    while upper - lower > 1:
        middle = (lower + upper) // 2
        if observe(middle):
            upper = middle
        else:
            lower = middle

    selected = min(
        outcomes,
        key=lambda size: (abs(sum(outcomes[size]) / repeats - 0.5), size),
    )
    ordered = {str(size): outcomes[size] for size in sorted(outcomes)}
    search = {"largest_below_half": lower, "smallest_at_least_half": upper,
              "selected_training_size": selected}
    return ordered, selected, search


def adaptive_prefix(start, maximum, validate):
    """Find the smallest validated nested prefix using bracketing and refinement."""
    if maximum < 1:
        raise ValueError("adaptive evaluation needs a nonempty candidate pool")
    start = min(maximum, max(1, start))
    tested = {}

    def accepted(size):
        if size not in tested:
            tested[size] = bool(validate(size))
        return tested[size]

    lower = 0
    upper = start
    if not accepted(upper):
        lower = upper
        while upper < maximum:
            upper = min(maximum, upper * 2)
            if accepted(upper):
                break
            lower = upper
        if not tested[upper]:
            raise RuntimeError("no ranked prefix passed validation")

    while upper - lower > 1:
        middle = (lower + upper) // 2
        if accepted(middle):
            upper = middle
        else:
            lower = middle

    return upper, {"largest_failed": lower, "smallest_passed": upper,
                   "tested_sizes": list(tested)}


def prune_redundant(indices, measure, validate):
    """Remove tuples whose absence preserves strict continuous eviction."""
    selected = list(indices)
    rounds = []
    while len(selected) > 1:
        attempts = []
        removable = []
        for removed in selected:
            candidate = [index for index in selected if index != removed]
            isolated = list(measure(candidate))
            if not isolated or any(type(value) is not bool for value in isolated):
                raise ValueError("pruning returned invalid isolated observations")
            row = {"removed_index": removed,
                   "candidate_size": len(candidate),
                   "isolated_admissions": isolated}
            if all(isolated):
                continuous = list(validate(candidate))
                if (not continuous or
                        any(type(value) is not bool for value in continuous)):
                    raise ValueError("pruning returned invalid continuous observations")
                row["steady_state_admissions"] = continuous
                if all(continuous):
                    removable.append(removed)
            attempts.append(row)

        replacement = None
        combined = None
        if len(removable) == 1:
            replacement = [index for index in selected
                           if index != removable[0]]
        elif removable:
            combined_candidate = [index for index in selected
                                  if index not in removable]
            combined = {"removed_indices": removable,
                        "candidate_size": len(combined_candidate)}
            if combined_candidate:
                continuous = list(validate(combined_candidate))
                if (not continuous or
                        any(type(value) is not bool for value in continuous)):
                    raise ValueError("combined pruning returned invalid observations")
                combined["steady_state_admissions"] = continuous
                if all(continuous):
                    replacement = combined_candidate
            if replacement is None:
                replacement = [index for index in selected
                               if index != removable[0]]

        removed = ([] if replacement is None else
                   [index for index in selected if index not in replacement])
        rounds.append({"input_size": len(selected), "attempts": attempts,
                       "combined_removal": combined,
                       "removed_indices": removed})
        if not removed:
            break
        selected = replacement
    return selected, rounds
