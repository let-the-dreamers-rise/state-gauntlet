"""Fails the build if a schedule result is not what the kit claims."""
import json, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
bad = []


def expect(name, reused):
    r = json.loads((ROOT / "results" / (name + ".json")).read_text())
    ok = (r["leaves_reused"] > 0) if reused else (r["leaves_reused"] == 0)
    print("%-45s leaves reused %3d   %s" % (name, r["leaves_reused"], "as expected" if ok else "UNEXPECTED"))
    if not ok:
        bad.append(name)


# The unprotected store: restore and clone reuse one-time keys; racing does not.
expect("restore-bdk-dev", True)
expect("clone-bdk-dev", True)
expect("race-bdk-dev", False)
# The guard: no reuse anywhere.
for schedule in ("restore", "clone", "race", "crash"):
    expect(schedule + "-bdk-guard-selfid", False)
for schedule in ("restore", "clone", "race"):
    expect(schedule + "-bdk-guard-witness", False)
# Negative control.
expect("restore-bdk-guard-witness-indevice", True)
expect("clone-bdk-guard-witness-indevice", True)

f = json.loads((ROOT / "oracle" / "forgery-q3.json").read_text())
checks = dict(forged=f.get("found"), reference_accepts=f.get("reference_verifier_accepts"),
              bdk_accepts=f.get("bdk_dev_verifier", {}).get("forged") == "ACCEPT",
              control_rejected=f.get("bdk_dev_verifier", {}).get("forged_on_other_message") == "REJECT")
print("forgery self-test:", checks)
if not all(checks.values()):
    bad.append("forgery-q3")
lines = [l.split() for l in (ROOT / "results" / "watch-hashstone-sample.lines").read_text().splitlines()]
verified = [l for l in lines if l[3] == "stateful"]
deep = [l for l in verified if 255 - int(l[4]) > 32]
print("hashstone reader sample: %d signatures verified by the reference, %d deeper than 32 levels, %d not verified"
      % (len(verified), len(deep), len(lines) - len(verified)))
if len(verified) != 6 or len(lines) != 6 or len(deep) < 2:
    bad.append("watch-hashstone-sample")
sys.exit("unexpected: %s" % bad if bad else 0)
