"""state-gauntlet oracle library: detect reuse of a SHRINCS one-time leaf and prove it with a forgery.

Everything here works from public data only (public key, messages, signatures).
The reference implementation of the SHRINCS BIP draft is imported unmodified; call `load(ref_path)` first.
"""
import math, subprocess, sys
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from cost import forgery_bits

S = None
CTX = b""


def load(ref_path, ctx=b""):
    """Import impl/shrincs.py from a checkout of SHRINCS/shrincs-bip."""
    global S, CTX
    sys.path.insert(0, str(Path(ref_path).resolve()))
    from impl import shrincs
    S, CTX = shrincs, ctx
    return shrincs


def find_reuse(pub, observed):
    """observed: list of (message, signature). Returns {(leaf_height, leaf_index): [(message, signature), ...]}
    for every one-time leaf that signed two or more DIFFERENT messages. Stateless signatures are ignored."""
    by_leaf = defaultdict(dict)
    for m, sig in observed:
        if sig[0] == S.FXMSS_HEIGHT:
            continue
        p = parse_stateful(sig)
        by_leaf[(p["leaf_height"], p["leaf_index"])][m] = sig
    return {leaf: sorted(d.items()) for leaf, d in by_leaf.items() if len(d) > 1}


def parse_stateful(sig):
    """Split a public stateful signature into its fields (no secrets involved)."""
    leaf_height = sig[0]
    R = sig[1:17]
    depth = S.FXMSS_HEIGHT - leaf_height
    isz = S.ceildiv(min(depth, S.FXMSS_INDEX_BITS), 8)
    leaf_index = S.from_bytes(sig[17:17 + isz])
    body = sig[17 + isz:]
    counter = S.from_bytes(body[0:2])
    chains = [body[2 + i * 16: 2 + (i + 1) * 16] for i in range(S.WOTS_C_CHAIN_COUNT)]
    auth = body[2 + S.WOTS_C_CHAINS_SIZE:]
    return dict(leaf_height=leaf_height, R=R, leaf_index=leaf_index, isz=isz,
                counter=counter, chains=chains, auth=auth)


def index_vector(pub, message, p):
    pk_seed, sl_root, sf_root = pub[0:16], pub[16:32], pub[32:48]
    bound = S.to_bytes(0, 1) + S.to_bytes(len(CTX), 1) + CTX + sl_root + message
    digest = S.H_msg_sf(p["R"], pk_seed, sf_root, p["leaf_height"], p["leaf_index"], bound)
    v = S.wots_c_map_digest(pk_seed, digest, p["leaf_height"], p["leaf_index"], p["counter"])
    assert v is not None
    return v


def forge(pub, observed, target_message, budget):
    """observed: list of (message, signature) seen on the wire. Returns (forged_sig, stats)."""
    pk_seed, sl_root, sf_root = pub[0:16], pub[16:32], pub[32:48]
    parsed = [parse_stateful(sig) for _, sig in observed]
    assert len({(p["leaf_height"], p["leaf_index"]) for p in parsed}) == 1, "not the same leaf"
    vecs = [index_vector(pub, m, p) for (m, _), p in zip(observed, parsed)]
    bits, mins = forgery_bits(vecs)
    # lowest revealed value in each chain, and who revealed it
    low = [min(range(len(vecs)), key=lambda k: vecs[k][i]) for i in range(S.WOTS_C_CHAIN_COUNT)]
    p0 = parsed[0]
    bound = S.to_bytes(0, 1) + S.to_bytes(len(CTX), 1) + CTX + sl_root + target_message
    stats = dict(expected_bits=round(bits, 2), mins=mins, vectors=vecs)
    start, hashes, secs = 0, 0, 0.0
    while True:
        out = subprocess.run(
            [str(HERE / "grind"), pk_seed.hex(), sf_root.hex(), str(p0["leaf_height"]), str(p0["leaf_index"]),
             bound.hex(), "".join("%x" % m for m in mins), "4", str(start), str(min(budget - secs, 500))],
            capture_output=True, text=True, check=True).stdout.split()
        kv = dict(x.split("=") for x in out[1:])
        hashes += int(kv["hashes"]); secs += float(kv["seconds"])
        if out[0] == "FOUND":
            break
        start = int(kv["next"])
        if secs >= budget:
            stats.update(found=False, hashes=hashes, seconds=round(secs, 1), resume_at=start)
            return None, stats
    R, counter = bytes.fromhex(kv["R"]), int(kv["counter"])
    digest = S.H_msg_sf(R, pk_seed, sf_root, p0["leaf_height"], p0["leaf_index"], bound)
    want = S.wots_c_map_digest(pk_seed, digest, p0["leaf_height"], p0["leaf_index"], counter)
    assert want is not None and all(w >= m for w, m in zip(want, mins))
    chains = []
    for i in range(S.WOTS_C_CHAIN_COUNT):      # walk each chain forward from the lowest revealed node
        src = parsed[low[i]]["chains"][i]
        chains.append(S.wots_c_chain_iter(src, mins[i], want[i], pk_seed, p0["leaf_height"], p0["leaf_index"], i))
    sig = (S.to_bytes(p0["leaf_height"], 1) + R + S.to_bytes(p0["leaf_index"], p0["isz"])
           + S.to_bytes(counter, 2) + b"".join(chains) + p0["auth"])
    stats.update(found=True, hashes=hashes, measured_bits=round(math.log2(hashes), 2),
                 seconds=round(secs, 1), R=R.hex(), counter=counter, forged_vector=want)
    return sig, stats


