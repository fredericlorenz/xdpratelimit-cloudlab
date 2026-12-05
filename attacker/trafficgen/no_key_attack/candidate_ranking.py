"""Rank candidate tuples from binary group-test observations."""


def rank_prefix(training, candidate_count, limit):
    """Rank candidates using only the first ``limit`` observed trials.

    The effect of a candidate is its admission probability when included
    minus its admission probability when excluded. A positive effect means
    that including the candidate correlates with successful eviction.
    """
    if type(candidate_count) is not int or candidate_count < 1:
        raise ValueError("candidate count must be a positive integer")
    if type(limit) is not int or not 1 <= limit <= len(training):
        raise ValueError("ranking limit must be within the observed trials")

    included = [0] * candidate_count
    positive_in = [0] * candidate_count
    total_positive = 0
    for row in training[:limit]:
        indices = row.get("indices")
        if (not isinstance(indices, list) or
                any(type(index) is not int or not 0 <= index < candidate_count
                    for index in indices) or
                len(indices) != len(set(indices))):
            raise ValueError("training trial contains invalid candidate indices")
        if type(row.get("admitted")) is not bool:
            raise ValueError("training trial has no binary admission result")
        admitted = int(row["admitted"])
        total_positive += admitted
        for index in indices:
            included[index] += 1
            positive_in[index] += admitted

    if not 0 < total_positive < limit:
        raise ValueError("observed trials do not straddle the eviction threshold")

    scores = []
    for index in range(candidate_count):
        if included[index] in (0, limit):
            raise ValueError("candidate inclusion is degenerate")
        with_candidate = positive_in[index] / included[index]
        without_candidate = ((total_positive - positive_in[index]) /
                             (limit - included[index]))
        scores.append((index, with_candidate - without_candidate))
    scores.sort(key=lambda item: (-item[1], item[0]))
    return scores
