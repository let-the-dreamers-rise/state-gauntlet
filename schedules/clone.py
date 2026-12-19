"""Schedule: the key and its state are copied to a second device (hot standby, migrated server, second laptop)
and both keep signing.
usage: python3 -I clone.py <shrincs-bip checkout> <name> <adapter> <before> <each> [adapter opts]"""
import shutil, sys
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import Signer
ref, name, adapter, before, each = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4]), int(sys.argv[5])
s = Signer(name, adapter, ref, "clone", opts=sys.argv[6:])
for i in range(before):
    s.sign(s.msg("before", i))
twin = s.device.with_name(s.device.name + "-twin")
shutil.copytree(s.device, twin)
for i in range(each):
    s.sign(s.msg("device-a", i))
    s.sign(s.msg("device-b", i), state=str(twin / "key.state"))
s.report("clone", signatures_before_copy=before, signatures_per_device_after_copy=each)
