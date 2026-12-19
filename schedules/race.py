"""Schedule: several wallet processes sign different transactions at the same moment.
usage: python3 -I race.py <shrincs-bip checkout> <name> <adapter> <rounds> <procs> [adapter opts]"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import Signer
ref, name, adapter, rounds, procs = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4]), int(sys.argv[5])
s = Signer(name, adapter, ref, "race", opts=sys.argv[6:])
for r in range(rounds):
    msgs = [s.msg(r, p) for p in range(procs)]
    for m, p in [(m, s.start(m)) for m in msgs]:
        s.collect(m, p)
s.report("race", rounds=rounds, processes_per_round=procs)
