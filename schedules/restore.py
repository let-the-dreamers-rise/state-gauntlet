"""Schedule: the device is rolled back to an earlier backup (disk image, VM snapshot, cloud sync, restored laptop).
The signer makes `before` signatures, a backup of its whole state directory is taken, it makes `after` more
signatures, the backup is restored, and it signs `after` new messages.
usage: python3 -I restore.py <shrincs-bip checkout> <name> <adapter> <before> <after> [adapter opts]"""
import shutil, sys
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import Signer
ref, name, adapter, before, after = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4]), int(sys.argv[5])
s = Signer(name, adapter, ref, "restore", opts=sys.argv[6:])
for i in range(before):
    s.sign(s.msg("before", i))
backup = s.device.with_name(s.device.name + "-backup")
shutil.copytree(s.device, backup)
for i in range(after):
    s.sign(s.msg("after-backup", i))
shutil.rmtree(s.device)
shutil.copytree(backup, s.device)          # the rollback
for i in range(after):
    s.sign(s.msg("after-restore", i))
s.report("restore", signatures_before_backup=before, signatures_between_backup_and_restore=after)
