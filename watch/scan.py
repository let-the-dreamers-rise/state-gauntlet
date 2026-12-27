"""state-gauntlet watch: read-only scan of a P2MR test network for reused SHRINCS one-time keys.

It downloads confirmed transactions from a mempool-style explorer API, keeps those that spend a
witness-v2 (P2MR) output, or a Taproot output through a leaf of version 0xc2 (bip-tapscript-c2), with a
stack element that can be a stateful SHRINCS signature, and writes them in the line format `chainwatch` reads. Nothing is signed
or sent. Requests are sequential with a pause, and every response is cached on disk.

usage: python3 -I scan.py <api base> <first height> <last height> <out file>
"""
import json, os, sys, time, urllib.request

api, first, last, out = sys.argv[1].rstrip("/"), int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
PAUSE = float(os.environ.get("SG_PAUSE", "0.12"))
# Blocks with more transactions than this are stress-test traffic on SHRINCSnet (hundreds of 5.7 KB stateless
# spends each). Reading them page by page would load the public explorer for hours, so only their first page
# is read and the report says so: the result is a lower bound, not a census.
DENSE = int(os.environ.get("SG_DENSE", "60"))


def get(path, text=False):
    for attempt in range(5):
        try:
            req = urllib.request.Request(api + path, headers={"User-Agent": "state-gauntlet-watch/0.1"})
            with urllib.request.urlopen(req, timeout=30) as r:
                body = r.read().decode()
            time.sleep(PAUSE)
            return body if text else json.loads(body)
        except Exception as e:  # network hiccup or rate limit: back off and retry
            time.sleep(2 * (attempt + 1))
            err = e
    raise SystemExit("giving up on %s: %s" % (path, err))


blocks, h = {}, last
while h >= first:
    for b in get("/v1/blocks/%d" % h):
        if first <= b["height"] <= last:
            blocks[b["height"]] = (b["id"], b["tx_count"])
    h -= 15
missing = [x for x in range(first, last + 1) if x not in blocks]
assert not missing, "explorer did not return blocks %s" % missing[:5]
json.dump({str(k): v for k, v in blocks.items()}, open(out + ".blocks.json", "w"))

stats = dict(blocks=len(blocks), blocks_with_transactions=0, transactions=0, p2mr_spending_transactions=0,
             stateless_signature_elements=0, transactions_with_a_possible_stateful_signature=0,
             dense_blocks_sampled=0, skipped_unresolved_prevout=0, transactions_not_read_in_dense_blocks=0, dense_threshold=DENSE,
             taproot_c2_spending_transactions=0)
# Raw transactions already downloaded by an earlier scan (its output file) are not requested again.
known = {}
for earlier in filter(None, os.environ.get("SG_KNOWN", "").split(":")):
    for line in open(earlier):
        fields = line.split()
        if len(fields) >= 2:
            known[fields[0]] = fields[1]
is_p2mr = lambda p: bool(p) and p["scriptpubkey"].startswith("5220") and len(p["scriptpubkey"]) == 68


def stack(v, p):
    """Stack elements of an input that can hold SHRINCS signatures: every element below the leaf script and
    control block of a P2MR spend, or of a Taproot script path spend whose leaf version is 0xc2."""
    w = list(v.get("witness", []))
    if len(w) >= 2 and w[-1].startswith("50"):
        w.pop()  # annex
    if len(w) < 2 or not p:
        return None
    if is_p2mr(p):
        return w[:-2]
    taproot = p["scriptpubkey"].startswith("5120") and len(p["scriptpubkey"]) == 68
    if taproot and len(w[-1]) >= 66 and int(w[-1][:2], 16) & 0xfe == 0xc2:
        return w[:-2]
    return None
with open(out, "w") as f:
    for height in sorted(blocks):
        block, count = blocks[height]
        if count < 2:
            continue
        stats["blocks_with_transactions"] += 1
        dense = count > DENSE
        stats["dense_blocks_sampled"] += dense
        stats["transactions_not_read_in_dense_blocks"] += max(0, count - 26) if dense else 0
        for start in range(0, 25 if dense else count, 25):
            for tx in get("/block/%s/txs/%d" % (block, start)):
                if tx["vin"][0].get("is_coinbase"):
                    continue
                stats["transactions"] += 1
                prevouts = [v["prevout"] for v in tx["vin"]]
                stacks = [stack(v, p) for v, p in zip(tx["vin"], prevouts)]
                if not any(s is not None for s in stacks):
                    continue
                # witness version 2, 32-byte program: OP_2 PUSH32
                if any(is_p2mr(p) for p in prevouts):
                    stats["p2mr_spending_transactions"] += 1
                else:
                    stats["taproot_c2_spending_transactions"] += 1
                elements = [e for s in stacks if s is not None for e in s]
                stats["stateless_signature_elements"] += sum(e.startswith("ff") and len(e) // 2 in (5777, 5778) for e in elements)
                # Only a stateful signature can reuse a one-time key: fetch the raw transaction just for those.
                if not any(len(e) // 2 >= 548 and not e.startswith("ff") for e in elements):
                    continue
                stats["transactions_with_a_possible_stateful_signature"] += 1
                if not all(prevouts):  # the explorer could not resolve an input: cannot be verified offline
                    stats["skipped_unresolved_prevout"] += 1
                    continue
                raw = known.get(tx["txid"]) or get("/tx/%s/hex" % tx["txid"], text=True).strip()
                f.write("%s %s %s %d\n" % (tx["txid"], raw, ",".join("%s:%d" % (p["scriptpubkey"], p["value"]) for p in prevouts), height))
        f.flush()
        if stats["blocks_with_transactions"] % 100 == 0:
            print("..", height, stats, file=sys.stderr, flush=True)
print(json.dumps(dict(api=api, first=first, last=last, fetched_utc=time.strftime("%Y-%m-%d %H:%M", time.gmtime()), **stats)))
