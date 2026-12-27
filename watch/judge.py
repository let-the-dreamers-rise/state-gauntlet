"""state-gauntlet watch: verify `chainwatch --hashstone` candidates with the BIP 363 reference verifier.

`chainwatch --hashstone` prints, for every stack element of a 0xc2 leaf spend that is encoded as a stateful
SHRINCS signature, the message it would sign for each 48-byte key in the leaf. This script gives each
candidate to the unmodified reference implementation, with the context bip-tapscript-c2 specifies, and
writes the lines `reuse.py` reads. A signature no key accepts is kept as "unverified" and never counted
as belonging to a key. Stateless elements are counted by their encoding only.

usage: python3 -I judge.py <shrincs-bip checkout> < candidates > lines
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "oracle"))
import shrincs_oracle as O

CONTEXT = b"bitcoin/tapscript"
S = O.load(sys.argv[1], CONTEXT)
slots, order = {}, []
for line in sys.stdin:
    p = line.split()
    if p[3] == "stateless":
        print(line.strip())
        continue
    txid, vin, key, _, slot, message, sig, leaf = p
    k = (txid, vin, slot)
    if k not in slots:
        slots[k] = dict(sig=sig, leaf=leaf, message=message, signer=None)
        order.append(k)
    if slots[k]["signer"] is None and key != "-" and S.shrincs_verify(bytes.fromhex(message), bytes.fromhex(sig), CONTEXT, bytes.fromhex(key)):
        slots[k]["signer"] = key
for txid, vin, slot in order:
    c = slots[(txid, vin, slot)]
    f = O.parse_stateful(bytes.fromhex(c["sig"]))
    if c["signer"]:
        print(txid, vin, c["signer"], "stateful", f["leaf_height"], f["leaf_index"], c["message"], c["sig"])
    else:
        print("%s %s not verified: no 48-byte key in the leaf accepts stack element %s" % (txid, vin, slot), file=sys.stderr)
        print(txid, vin, "leaf:%s:%s" % (c["leaf"], slot), "unverified", f["leaf_height"], f["leaf_index"], "-", c["sig"])
