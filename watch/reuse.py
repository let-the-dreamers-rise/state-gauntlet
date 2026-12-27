"""state-gauntlet watch: find one-time keys that signed more than once in `chainwatch` output.

For verified signatures the exact forgery cost is counted from the two (or more) messages.
This script never produces a forged signature: the keys on a public network belong to other people.

usage: python3 -I reuse.py <shrincs-bip checkout> <txs file> <chainwatch output> <scan json> <report json> [context]

The context is the SHRINCS context string the network signs with: empty on the first SHRINCSnet chain,
`bitcoin/tapscript` under Hashstone. It only matters for the cost count of a reused key.
"""
import collections, json, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "oracle"))
import shrincs_oracle as O

ref, txs, lines, scan, out = sys.argv[1:6]
O.load(ref, sys.argv[6].encode() if len(sys.argv) > 6 else b"")
height = {}
for l in open(txs):
    p = l.split()
    height[p[0]] = int(p[3])
seen, loose, counts = collections.defaultdict(dict), collections.defaultdict(dict), collections.Counter()
for l in open(lines):
    p = l.split()
    txid, vin, key, kind = p[0], int(p[1]), p[2], p[3]
    counts[kind] += 1
    if kind == "stateful":
        # Two spends are two messages even when the reader could not recover the message bytes ("-"):
        # the sighash commits to the transaction and the input. Keep such spends apart instead of merging them.
        seen[(key, int(p[4]), int(p[5]))].setdefault(p[6] if p[6] != "-" else "-%s:%d" % (txid, vin), (p[7], txid, vin))
    elif kind == "unverified":
        loose[(key, int(p[4]), int(p[5]))].setdefault(p[7], (txid, vin))
keys = {k[0] for k in seen}
reused = []
for (key, h, idx), by_msg in sorted(seen.items()):
    if len(by_msg) < 2:
        continue
    pub = bytes.fromhex(key)
    entry = dict(pubkey=key, leaf_height=h, leaf_index=idx, signatures=len(by_msg),
                 spends=[dict(txid=t, input=v, block=height[t], sighash=None if m.startswith("-") else m[:64]) for m, (s, t, v) in by_msg.items()])
    if not any(m.startswith("-") for m in by_msg):
        vectors = [O.index_vector(pub, bytes.fromhex(m), O.parse_stateful(bytes.fromhex(s))) for m, (s, t, v) in by_msg.items()]
        entry["forgery_cost_bits"] = round(O.forgery_bits(vectors)[0], 1)
    reused.append(entry)
candidates = [dict(leaf=k[0][:40] + "...", leaf_height=k[1], leaf_index=k[2], spends=[dict(txid=t, input=v, block=height[t]) for t, v in s.values()])
              for k, s in sorted(loose.items()) if len(s) > 1]
report = dict(scan=json.load(open(scan)), signatures=dict(counts), shrincs_keys_with_stateful_signatures=len(keys),
              keys_with_a_reused_leaf=len({r["pubkey"] for r in reused}), reused_leaves=reused,
              unverified_repeated_positions=candidates)
Path(out).write_text(json.dumps(report, indent=1))
print(json.dumps({k: v for k, v in report.items() if k not in ("reused_leaves", "unverified_repeated_positions")}))
for r in reused:
    print(r["pubkey"][:16], r["leaf_height"], r["leaf_index"], r["signatures"], r.get("forgery_cost_bits"), [(s["block"], s["txid"][:10]) for s in r["spends"]])
print("unverified repeated positions:", len(candidates))
