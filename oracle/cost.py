"""Exact forgery cost for reused WOTS+C leaves (SHRINCS stateful path).

Given the chain-index vectors revealed by q signatures on one leaf, a forger
can sign any digest whose index vector c satisfies c[i] >= min over the
revealed vectors at every chain i (hash chains only go forward) and
sum(c) == WOTS_C_CONSTANT_SUM. This module counts those vectors exactly.
"""
from math import log2

CHAIN_BITS = 4
CHAIN_COUNT = 32
W = 1 << CHAIN_BITS
CONSTANT_SUM = 240


def reachable_fraction(mins):
    """Fraction of all 16^32 index vectors that are forgeable: c >= mins, sum == 240."""
    assert len(mins) == CHAIN_COUNT
    ways = {0: 1}
    for m in mins:
        nxt = {}
        for s, n in ways.items():
            for d in range(m, W):
                t = s + d
                if t <= CONSTANT_SUM:
                    nxt[t] = nxt.get(t, 0) + n
        ways = nxt
    return ways.get(CONSTANT_SUM, 0) / float(W ** CHAIN_COUNT)


def forgery_bits(index_vectors):
    """log2 of the expected number of H_grind evaluations to forge, given revealed vectors."""
    mins = [min(v[i] for v in index_vectors) for i in range(CHAIN_COUNT)]
    f = reachable_fraction(mins)
    return (float('inf') if f == 0 else -log2(f)), mins


if __name__ == '__main__':
    import random, statistics, sys
    rng = random.Random(1)

    def rand_vec():
        while True:
            v = [rng.randrange(W) for _ in range(CHAIN_COUNT)]
            if sum(v) == CONSTANT_SUM:
                return v

    for q in (1, 2, 3, 4, 5, 8, 16):
        bits = [forgery_bits([rand_vec() for _ in range(q)])[0] for _ in range(400)]
        bits.sort()
        print(f"q={q:2d} signatures on one leaf: median 2^{statistics.median(bits):.1f}, "
              f"best 5% <= 2^{bits[len(bits)//20]:.1f}, worst 2^{bits[-1]:.1f}")
