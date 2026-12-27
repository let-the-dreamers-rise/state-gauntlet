#!/usr/bin/env bash
# Fetches the pinned third-party sources the kit tests against. They are never modified.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p targets
fetch() { # name url commit
  if [ ! -d "targets/$1/.git" ]; then git clone --quiet "$2" "targets/$1"; fi
  git -C "targets/$1" fetch --quiet origin "$3" 2>/dev/null || true
  git -C "targets/$1" checkout --quiet "$3"
}
fetch shrincs-bip https://github.com/SHRINCS/shrincs-bip aba7b302fbd97059a52f06c3feb2acde9d3f56e0
# The same reference at a later commit, for the Hashstone chain reader: BIP 363 now encodes the leaf index of a
# stateful signature in at most 4 bytes, which the commit above (and bdk-dev 6c7e049) predates.
fetch shrincs-bip-current https://github.com/SHRINCS/shrincs-bip f1af5a76edaec3dc7330bad2a237c08b0f78fc1b
