"""Fit and use an affine RSS-class model with a learned or fixed number of class bits.

The model partitions attacker-controlled source-address and source-port bits
into 2^k unlabeled classes and learns k from the tuples that share a class
unless k is given. It
does not recover the RSS key or physical queue number. Later admission
experiments must identify the active class.
"""

import ipaddress
import random


WIDTH = 32
MAX_CLASS_BITS = 4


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


def nullspace(rows):
    """Return the parity checks of the rows' span when it leaves 1 to MAX_CLASS_BITS free."""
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
        if len(pivots) == WIDTH:
            return None
    if WIDTH - len(pivots) > MAX_CLASS_BITS:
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


def class_count(masks):
    if not 1 <= len(masks) <= MAX_CLASS_BITS:
        raise ValueError(f"the class model requires 1 to {MAX_CLASS_BITS} parity masks")
    return 1 << len(masks)


def syndrome(value, masks):
    class_count(masks)
    return sum(parity(value & mask) << bit for bit, mask in enumerate(masks))


def fit_consensus(vectors, *, attempts, base_count, sample_size, seed, bits=None):
    """Find the class model whose support most exceeds the support expected by chance.

    A model with k class bits matches a random tuple with probability 2^-k. Coarser models
    gain that chance support and finer models lose class members, so the score selects k.
    The score counts only tuples outside the sample and its base, which every model fits.
    With bits given, only models with that many class bits are considered.
    """
    if (
        type(attempts) is not int
        or attempts < 1
        or type(base_count) is not int
        or base_count < 1
        or type(sample_size) is not int
        or sample_size < WIDTH - 1
        or (bits is not None and (type(bits) is not int or not 1 <= bits <= MAX_CLASS_BITS))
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
        masks = nullspace([value for _, value in sample])
        if masks is None or (bits is not None and len(masks) != bits):
            continue

        support = [
            index for index, value in enumerate(vectors) if syndrome(value ^ base, masks) == 0
        ]
        used = {index for index, _ in sample} | {base_index}
        held_out = len(vectors) - len(used)
        score = len(set(support) - used) - held_out / class_count(masks)
        if best is None or score > best["score"]:
            best = {
                "base_index": base_index,
                "masks": masks,
                "support": support,
                "score": score,
                "attempt": attempt + 1,
            }

    if best is None:
        raise ValueError("no consensus class model found")
    return best


def port_basis(masks):
    """Find the lowest source-port bits whose flips together reach every class."""
    basis = []
    reachable = {0}
    for bit in range(16):
        flipped = syndrome(1 << bit, masks)
        if flipped not in reachable:
            basis.append(bit)
            reachable |= {value ^ flipped for value in reachable}
        if len(basis) == len(masks):
            return tuple(basis)
    raise ValueError("the fitted classes cannot all be reached through source ports")


def choose_port(source_suffix, class_index, masks, basis, rng):
    if not 0 <= class_index < class_count(masks):
        raise ValueError("class index exceeds the class count")
    for _ in range(100):
        port = rng.randrange(1024, 65536)
        for flip in range(class_count(masks)):
            candidate = port
            for position, bit in enumerate(basis):
                candidate ^= ((flip >> position) & 1) << bit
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

    schedules = {class_index: [] for class_index in range(class_count(masks))}
    sources = []
    for offset in offsets:
        source = str(network.network_address + offset)
        if source in excluded_sources:
            if requested_sources:
                raise ValueError("requested source appeared in the training pool")
            continue
        sources.append(source)

        for class_index in schedules:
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
