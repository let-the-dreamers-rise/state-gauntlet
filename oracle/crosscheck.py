"""Ask a second, independent verifier (bdk-dev's Rust SHRINCS crate) about each forgery report."""
import json, subprocess, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
BIN = HERE.parent / "target/release/sg-bdk-verify"
for f in sorted(HERE.glob("forgery-*.json")):
    r = json.loads(f.read_text())
    if not r.get("found"):
        continue
    def ask(m, s):
        return subprocess.run([str(BIN), r["pubkey"], m, s], capture_output=True, text=True).stdout.strip()
    honest = [ask(o["message"], o["signature"]) for o in r["observed"]]
    forged = ask(r["target_message"], r["forged_signature"])
    # negative control: the forged signature must not verify for a different message
    control = ask(r["observed"][0]["message"], r["forged_signature"])
    r["bdk_dev_verifier"] = dict(honest=honest, forged=forged, forged_on_other_message=control)
    f.write_text(json.dumps(r, indent=1))
    print(f.name, "honest", honest, "forged", forged, "control", control)
