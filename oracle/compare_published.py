"""Reconciles the exact count in cost.py with published estimates of the two-signature case.

Tajan (Project Eleven, 4 Dec 2026, "WOTS+ vs WOTS+C") simulated 1,000 random pairs for 32 chains, w = 16,
target sum 240 and reports about 34 bits "on average over the pairs". Averaging the success probability over
pairs and then taking the logarithm is dominated by the easy pairs; the typical (median) pair costs more.
This script computes both figures from the exact count so the two can be compared.
"""
import json, os, random, statistics, sys
from math import log2
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from cost import reachable_fraction, CHAIN_COUNT, W, CONSTANT_SUM

def main(pairs=1000, seed=2026, out=None):
    rng = random.Random(seed)
    def rand_vec():
        while True:
            v = [rng.randrange(W) for _ in range(CHAIN_COUNT)]
            if sum(v) == CONSTANT_SUM:
                return v
    fractions = []
    for _ in range(pairs):
        a, b = rand_vec(), rand_vec()
        fractions.append(reachable_fraction([min(x, y) for x, y in zip(a, b)]))
    bits = sorted(-log2(f) for f in fractions)
    result = {
        "parameters": {"chains": CHAIN_COUNT, "w": W, "constant_sum": CONSTANT_SUM},
        "pairs": pairs, "seed": seed,
        "median_bits": round(statistics.median(bits), 1),
        "min_bits": round(bits[0], 1), "max_bits": round(bits[-1], 1),
        "bits_of_average_success_probability": round(-log2(statistics.mean(fractions)), 1),
        "published_for_comparison": "about 34 bits on average over 1,000 pairs (Tajan, Project Eleven, 4 Dec 2026)",
    }
    print(json.dumps(result, indent=1))
    if out:
        json.dump(result, open(out, "w"), indent=1)

if __name__ == "__main__":
    main(out=sys.argv[1] if len(sys.argv) > 1 else None)
