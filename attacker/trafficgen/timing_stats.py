"""Statistics that compare the RTTs and losses of two timing classes."""

import math
import random
import statistics


def percentile(values, probability):
    ordered = sorted(values)
    if not ordered:
        return None

    position = (len(ordered) - 1) * probability
    lower = math.floor(position)
    upper = math.ceil(position)

    if lower == upper:
        return ordered[lower]
    return ordered[lower] + (ordered[upper] - ordered[lower]) * (position - lower)


def auc_greater(positive, negative):
    """Probability that a positive value exceeds a negative one, ties counting half."""
    if not positive or not negative:
        return None

    labelled = sorted(
        [(value, True) for value in positive] + [(value, False) for value in negative]
    )

    wins = 0.0
    negatives_before = 0
    cursor = 0

    while cursor < len(labelled):
        end = cursor
        while end < len(labelled) and labelled[end][0] == labelled[cursor][0]:
            end += 1
        tied_positive = sum(label for _, label in labelled[cursor:end])
        tied_negative = end - cursor - tied_positive
        wins += tied_positive * negatives_before + 0.5 * tied_positive * tied_negative
        negatives_before += tied_negative
        cursor = end

    return wins / (len(positive) * len(negative))


def superiority(differences):
    """Share of positive paired differences, ties counting half."""
    if not differences:
        return None

    positive = sum(value > 0 for value in differences)
    tied = sum(value == 0 for value in differences)

    return (positive + 0.5 * tied) / len(differences)


def permutation_pvalue(left, right, permutations, seed, statistic=statistics.median):
    """One-sided p-value for statistic(left) - statistic(right) under shuffled labels."""
    if not left or not right:
        return None

    observed = statistic(left) - statistic(right)
    combined = [*left, *right]
    count = len(left)
    randomizer = random.Random(seed)
    at_least_observed = 0

    for _ in range(permutations):
        randomizer.shuffle(combined)
        if statistic(combined[:count]) - statistic(combined[count:]) >= observed:
            at_least_observed += 1

    return (at_least_observed + 1) / (permutations + 1)


def paired_permutation_pvalue(differences, permutations, seed, statistic=statistics.mean):
    """One-sided p-value for statistic(differences) under random sign flips."""
    if not differences:
        return None

    observed = statistic(differences)
    randomizer = random.Random(seed)
    at_least_observed = 0

    for _ in range(permutations):
        flipped = [value if randomizer.randrange(2) else -value for value in differences]
        if statistic(flipped) >= observed:
            at_least_observed += 1

    return (at_least_observed + 1) / (permutations + 1)


def fisher_exact_pvalues(left_success, left_trials, right_success, right_trials):
    """Fisher's exact test as (greater, less, two-sided) p-values for the left success count."""
    total_success = left_success + right_success
    total_trials = left_trials + right_trials
    if not total_trials:
        return None, None, None

    denominator = math.comb(total_trials, total_success)
    lowest = max(0, total_success - right_trials)
    highest = min(left_trials, total_success)

    probabilities = {}
    for candidate in range(lowest, highest + 1):
        remaining = total_success - candidate
        if 0 <= remaining <= right_trials:
            probabilities[candidate] = (
                math.comb(left_trials, candidate) * math.comb(right_trials, remaining) / denominator
            )

    observed = probabilities[left_success]
    greater = sum(
        probability for candidate, probability in probabilities.items() if candidate >= left_success
    )
    less = sum(
        probability for candidate, probability in probabilities.items() if candidate <= left_success
    )
    two_sided = sum(
        probability for probability in probabilities.values() if probability <= observed + 1e-15
    )

    return greater, less, min(1.0, two_sided)
