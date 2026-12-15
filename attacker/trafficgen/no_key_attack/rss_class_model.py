"""Fit and use a two-bit affine RSS-class model.

The model partitions attacker-controlled source-address and source-port bits
into four unlabeled classes. It does not recover the RSS key or physical queue
numberr. Later admission experiments must identify the active class.
"""

import ipaddress
import random


WIDTH = 32
TARGET_RANK = WIDTH - 2


def source_network(value):
    network = (
        value
        if isinstance(value, ipaddress.IPv4Network)
        else ipaddress.ip_network(value, strict=True)
    )
    if not isinstance(network, ipaddress.IPv4Network) or network.prefixlen != 16:
        raise ValueError("RSS class model requires an IPv4 /16 source network")
    return network


def parity(value):
    return value.bit_count() & 1


def tuple_vector(item, network):
    """Encode the variable /16 source suffix and UDP source port."""
    network = source_network(network)
    address = ipaddress.ip_address(item["source"])
    if not isinstance(address, ipaddress.IPv4Address) or address not in network:
        raise ValueError("tuple source is outside the source network")
    port = item["source_port"]
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("tuple source port is invalid")
    suffix = int(address) - int(network.network_address)
    return (suffix << 16) | port


def nullspace_two(rows):
    """Return two parity checks when rows span a 30-dimensional subspace."""
    pivots = {}
    for row in rows:
        if type(row) is not int or not 0 <= row < 1 << WIDTH:
            raise ValueError("rows must be unsigned 32-bit integers")
        value = row
        while value:
            pivot = value.bit_length() - 1
            if pivot in pivots:
                value ^= pivots[pivot]
            else:
                pivots[pivot] = value
                break
        if len(pivots) > TARGET_RANK:
            return None
    if len(pivots) != TARGET_RANK:
        return None

    free = [bit for bit in range(WIDTH) if bit not in pivots]
    masks = []
    for bit in free:
        mask = 1 << bit
        for pivot in sorted(pivots):
            if parity(pivots[pivot] & mask):
                mask ^= 1 << pivot
        masks.append(mask)
    return tuple(masks)


def syndrome(value, masks):
    if len(masks) != 2:
        raise ValueError("the class model requires two parity masks")
    return parity(value & masks[0]) | (parity(value & masks[1]) << 1)


def fit_consensus(vectors, *, attempts, base_count, sample_size, seed):
    """Find the two-bit class model supported by the largest tuple subset."""
    if (
        type(attempts) is not int
        or attempts < 1
        or type(base_count) is not int
        or base_count < 1
        or type(sample_size) is not int
        or sample_size < TARGET_RANK
    ):
        raise ValueError("invalid consensus search parameters")
    if len(vectors) < sample_size + 1 or len(set(vectors)) != len(vectors):
        raise ValueError("need distinct tuples beyond the sample size")

    rng = random.Random(seed)
    bases = rng.sample(range(len(vectors)), min(base_count, len(vectors)))
    best = None
    for attempt in range(attempts):
        base_index = bases[attempt % len(bases)]
        base = vectors[base_index]
        differences = [
            (index, value ^ base) for index, value in enumerate(vectors) if index != base_index
        ]
        sample = rng.sample(differences, sample_size)
        masks = nullspace_two([value for _, value in sample])
        if masks is None:
            continue

        support = [
            index for index, value in enumerate(vectors) if syndrome(value ^ base, masks) == 0
        ]
        if best is None or len(support) > len(best["support"]):
            best = {
                "base_index": base_index,
                "masks": masks,
                "support": support,
                "attempt": attempt + 1,
            }
            if len(support) == len(vectors):
                break

    if best is None:
        raise ValueError("no two-bit consensus class model found")
    return best


def port_basis(masks):
    """Find two source-port bits that independently select all four classes."""
    bit_syndromes = [syndrome(1 << bit, masks) for bit in range(16)]
    for first in range(16):
        for second in range(first + 1, 16):
            if (
                bit_syndromes[first]
                and bit_syndromes[second]
                and bit_syndromes[first] != bit_syndromes[second]
            ):
                return first, second
    raise ValueError("the fitted classes cannot all be reached through source ports")


def choose_port(source_suffix, class_index, masks, basis, rng):
    if not 0 <= class_index < 4:
        raise ValueError("class index must be in 0..3")
    for _ in range(100):
        port = rng.randrange(1024, 65536)
        for flip in range(4):
            candidate = port ^ ((flip & 1) << basis[0]) ^ (((flip >> 1) & 1) << basis[1])
            value = (source_suffix << 16) | candidate
            if candidate and syndrome(value, masks) == class_index:
                return candidate
    raise ValueError("could not select a nonzero source port")


def make_schedules(
    network, masks, excluded_sources, count, repeats, seed, destination_port, requested_sources=None
):
    """Generate fresh-source packet schedules for each unlabeled class."""
    network = source_network(network)
    if type(count) is not int or count < 1 or type(repeats) is not int or repeats < 1:
        raise ValueError("count and repeats must be positive integers")
    if type(destination_port) is not int or not 1 <= destination_port <= 65535:
        raise ValueError("destination port must be in 1..65535")

    rng = random.Random(seed)
    basis = port_basis(masks)
    if requested_sources:
        offsets = []
        for source in requested_sources:
            address = ipaddress.ip_address(source)
            if not isinstance(address, ipaddress.IPv4Address) or address not in network:
                raise ValueError("requested source is outside the model network")
            offsets.append(int(address) - int(network.network_address))
        if len(set(offsets)) != len(offsets):
            raise ValueError("requested source addresses must be distinct")
        if any(offset < 1 or offset >= network.num_addresses - 1 for offset in offsets):
            raise ValueError("requested source is not a usable host address")
        count = len(offsets)
    else:
        offsets = list(range(1, network.num_addresses - 1))
        rng.shuffle(offsets)

    schedules = {class_index: [] for class_index in range(4)}
    sources = []
    for offset in offsets:
        source = str(network.network_address + offset)
        if source in excluded_sources:
            if requested_sources:
                raise ValueError("requested source appeared in the training pool")
            continue
        sources.append(source)

        for class_index in range(4):
            port = choose_port(offset, class_index, masks, basis, rng)
            flow = {
                "source": source,
                "source_port": port,
                "destination_port": destination_port,
            }
            schedules[class_index].extend([flow] * repeats)
        if len(sources) == count:
            return sources, schedules
    raise ValueError("not enough unused source addresses for holdout")
