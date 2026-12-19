"""Shared pieces of the state-gauntlet schedules.

A signer adapter is any program with three commands:
    create <state path> <seed hex> <unbalanced depth>  -> pubkey hex on stdout
    sign   <state path> <seed hex> <msg hex> [opts]    -> signature hex on stdout, non-zero exit = refused
    verify <pubkey hex> <msg hex> <sig hex>            -> ACCEPT / REJECT
<state path> lives inside one directory (the "device"), which schedules may snapshot, copy or roll back.
"""
import hashlib, json, os, subprocess, sys, tempfile, time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "oracle"))
import shrincs_oracle as O

TARGET = hashlib.sha256(b"state-gauntlet ATTACKER sighash: pay everything to attacker").digest()


class Signer:
    def __init__(self, name, adapter, ref, label, depth=250, opts=()):
        self.name, self.adapter, self.opts = name, adapter, list(opts)
        self.S = O.load(ref)
        self.seed = (hashlib.sha256(b"state-gauntlet TEST KEY (%s), never fund" % label.encode()).digest()
                     + hashlib.sha256(label.encode()).digest()[:16]).hex()
        self.device = Path(tempfile.mkdtemp(prefix="sg-%s-" % label))
        self.state = str(self.device / "key.state")
        out = subprocess.run([adapter, "create", self.state, self.seed, str(depth)], capture_output=True, text=True, check=True)
        self.pub = bytes.fromhex(out.stdout.strip())
        self.observed, self.refused, self.stateless = [], 0, 0
        self.t0 = time.time()

    def msg(self, *tag):
        return hashlib.sha256(("sg %s %s" % (self.name, tag)).encode()).digest()

    def start(self, message, state=None):
        return subprocess.Popen([self.adapter, "sign", state or self.state, self.seed, message.hex()] + self.opts,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    def collect(self, message, proc):
        """Record a signature only if the signer released it (printed it and exited 0)."""
        out, _ = proc.communicate()
        if proc.returncode != 0 or not out.strip():
            self.refused += 1
            return None
        sig = bytes.fromhex(out.strip())
        assert self.S.shrincs_verify(message, sig, b"", self.pub), "adapter released an invalid signature"
        self.stateless += sig[0] == self.S.FXMSS_HEIGHT
        self.observed.append((message, sig))
        return sig

    def sign(self, message, state=None):
        return self.collect(message, self.start(message, state))

    def report(self, schedule, budget=500, **extra):
        budget = int(os.environ.get("SG_FORGE_BUDGET", budget))  # seconds of forging; 0 = detect and cost only
        reuse = O.find_reuse(self.pub, self.observed)
        r = dict(schedule=schedule, signer=self.name, options=self.opts, **extra,
                 signatures_released=len(self.observed), refused=self.refused, stateless=int(self.stateless),
                 leaves_reused=len(reuse), seconds=round(time.time() - self.t0, 1), pubkey=self.pub.hex())
        if reuse:
            cost = lambda v: O.forgery_bits([O.index_vector(self.pub, m, O.parse_stateful(s)) for m, s in v])[0]
            bits = sorted(round(cost(v), 1) for v in reuse.values())
            leaf, sigs = min(reuse.items(), key=lambda kv: cost(kv[1]))
            r.update(reuse_cost_bits_min=bits[0], reuse_cost_bits_median=bits[len(bits) // 2], reuse_cost_bits_max=bits[-1],
                     most_signatures_on_one_leaf=max(len(v) for v in reuse.values()))
            forged, stats = O.forge(self.pub, sigs, TARGET, budget) if budget > 0 else (None, dict(skipped=True))
            stats.pop("vectors", None)
            r.update(exploited_leaf=dict(height=leaf[0], index=leaf[1],
                                         observed=[dict(message=m.hex(), signature=s.hex()) for m, s in sigs]),
                     target_message=TARGET.hex(), forge=stats)
            if forged:
                r["forged_signature"] = forged.hex()
                r["reference_verifier_accepts"] = self.S.shrincs_verify(TARGET, forged, b"", self.pub)
                r["signer_own_verifier"] = subprocess.run([self.adapter, "verify", self.pub.hex(), TARGET.hex(), forged.hex()],
                                                          capture_output=True, text=True).stdout.strip()
        out = ROOT / "results" / ("%s-%s%s.json" % (schedule, self.name, "-" + "-".join(self.opts) if self.opts else ""))
        out.write_text(json.dumps(r, indent=1))
        short = {k: v for k, v in r.items() if k not in ("exploited_leaf", "forged_signature", "pubkey", "target_message")}
        if "forge" in short:
            short["forge"] = {k: v for k, v in short["forge"].items() if k in ("expected_bits", "found", "seconds", "measured_bits")}
        print(json.dumps(short))
        return r
