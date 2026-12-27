#!/usr/bin/env bash
# Builds the kit and runs the schedules that need no third-party build beyond the pinned BDK fork.
# Forging is limited to the 3-signature self-test here (seconds); the long forgeries are in results/.
set -euo pipefail
cd "$(dirname "$0")/.."
scripts/fetch-targets.sh
REF=targets/shrincs-bip
gcc -O3 -o oracle/grind oracle/grind.c -lcrypto -lpthread
cargo build --release --locked
W=$PWD/target/release/sg-bdk-wallet
G=$PWD/target/release/sg-bdk-guard

python3 -I oracle/forge.py "$REF" 3 300          # forge from three signatures on one leaf
python3 -I oracle/crosscheck.py                   # second verifier: bdk-dev's Rust crate

export SG_FORGE_BUDGET=0                          # schedules: detect and count only
python3 -I schedules/restore.py "$REF" bdk-dev "$W" 5 4
python3 -I schedules/clone.py   "$REF" bdk-dev "$W" 5 4
python3 -I schedules/race.py    "$REF" bdk-dev "$W" 30 4

export SG_GUARD=selfid
python3 -I schedules/restore.py "$REF" bdk-guard-selfid "$G" 5 4
python3 -I schedules/clone.py   "$REF" bdk-guard-selfid "$G" 5 4
python3 -I schedules/race.py    "$REF" bdk-guard-selfid "$G" 30 4
python3 -I schedules/crash.py   "$REF" bdk-guard-selfid "$G" 40 8

export SG_GUARD=witness
SG_WITNESS=$(mktemp -d) python3 -I schedules/restore.py "$REF" bdk-guard-witness "$G" 5 4
SG_WITNESS=$(mktemp -d) python3 -I schedules/clone.py   "$REF" bdk-guard-witness "$G" 5 4
SG_WITNESS=$(mktemp -d) python3 -I schedules/race.py    "$REF" bdk-guard-witness "$G" 30 4
# Negative control: a second site that is copied and rolled back with the device must NOT help.
SG_WITNESS=@device python3 -I schedules/restore.py "$REF" bdk-guard-witness-indevice "$G" 5 4
SG_WITNESS=@device python3 -I schedules/clone.py   "$REF" bdk-guard-witness-indevice "$G" 5 4

# Chain reader, Hashstone rules: five public SHRINCSnet transactions (P2MR and Taproot, shallow and deep leaves,
# one leaf with two keys) must verify under the current BIP 363 reference verifier.
target/release/sg-chainwatch --hashstone < watch/fixtures/hashstone-sample.txs \
  | python3 -I watch/judge.py targets/shrincs-bip-current > results/watch-hashstone-sample.lines

python3 -I ci/check.py
