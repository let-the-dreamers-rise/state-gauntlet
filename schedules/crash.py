"""Schedule: the signer process is killed (SIGKILL) at a random moment during signing, then the wallet signs again.
A signature counts only if it was fully released before the kill. Tests "store, then sign" against process death.
(Power loss, where unsynced writes vanish, needs a fault-injecting filesystem and is a separate schedule.)
usage: python3 -I crash.py <shrincs-bip checkout> <name> <adapter> <rounds> <max delay ms> [adapter opts]"""
import random, signal, sys, time
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import Signer
ref, name, adapter, rounds, max_ms = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4]), float(sys.argv[5])
s = Signer(name, adapter, ref, "crash", opts=sys.argv[6:])
rng, killed = random.Random(7), 0
for r in range(rounds):
    m = s.msg("victim", r)
    p = s.start(m)
    time.sleep(rng.uniform(0, max_ms) / 1000)
    if p.poll() is None:
        p.send_signal(signal.SIGKILL)
        killed += 1
    out = p.stdout.read().strip()
    p.wait()
    if p.returncode == 0 and out:
        sig = bytes.fromhex(out)
        if s.S.shrincs_verify(m, sig, b"", s.pub):
            s.observed.append((m, sig))
    s.sign(s.msg("next", r))               # the wallet is started again and signs something else
# Counters the store handed out but that never produced a released signature: kills that landed after the
# reservation. For an unbalanced tree the counter of a stateful signature is FXMSS_HEIGHT - 1 - leaf_height.
used = sorted(s.S.FXMSS_HEIGHT - 1 - sig[0] for _, sig in s.observed if sig[0] != s.S.FXMSS_HEIGHT and sig[17] == 1)
burned = (used[-1] + 1 - len(set(used))) if used else 0
s.report("crash", rounds=rounds, killed_mid_sign=killed, victim_signatures_released=len(s.observed) - rounds + s.refused,
         counters_burned_by_kills=burned)
