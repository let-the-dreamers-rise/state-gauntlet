"""Schedule: the signer process is killed while it holds its state lock. Afterwards the wallet must still be able
to sign (statefully or statelessly). A signer that refuses forever has an availability failure: funds on the
post-quantum path cannot move until someone repairs the state directory by hand.
usage: python3 -I stuck_lock.py <shrincs-bip checkout> <name> <adapter> <max delay ms> <tries>"""
import os, random, signal, sys, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import Signer
ref, name, adapter, max_ms, tries = sys.argv[1], sys.argv[2], sys.argv[3], float(sys.argv[4]), int(sys.argv[5])
s = Signer(name, adapter, ref, "stuck")
rng, kills, stuck_after = random.Random(11), 0, None
for k in range(tries):
    p = s.start(s.msg("victim", k))
    time.sleep(rng.uniform(0, max_ms) / 1000)
    if p.poll() is None:
        p.send_signal(signal.SIGKILL); kills += 1
    p.communicate()
    before = s.refused
    ok = [s.sign(s.msg("probe", k, j)) is not None for j in range(3)]
    if not any(ok):
        stuck_after = kills
        break
    s.refused = before + ok.count(False)
left = sorted(str(f.relative_to(s.device)) for f in s.device.rglob("*") if f.suffix in (".lock", ".tmp"))
time.sleep(2)
still = s.sign(s.msg("late probe")) is None if stuck_after else False
s.report("stuck_lock", kills=kills, stuck_after_kill_number=stuck_after, leftover_files=left, still_refusing_after_2s=still)
