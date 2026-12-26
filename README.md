# state-gauntlet

A test kit for the signing state of SHRINCS signers.

SHRINCS is the stateful post-quantum signature in the P2MR design proposed for Bitcoin
([Delving Bitcoin 3338](https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338), bitcoin/bips#2407).
Its compact signatures are safe only while a signer never uses the same one-time key twice. Which key comes next is a
counter that the wallet keeps on disk. This kit runs a signer through the things that happen to disks and processes
(races, kills, restores from backup, clones) and checks one thing: did any one-time key sign two different messages.
When one did, the kit computes a signature on a message the signer never saw, so the result cannot be argued with.

**Status: prototype.** Measurements are from 14 December 2026. Results and their limits are in [docs/EVIDENCE.md](docs/EVIDENCE.md).
The fix for the hashsig race is upstream as [andrepatta/hashsig#3](https://github.com/andrepatta/hashsig/pull/3) (opened 19 December 2026).

## What it found so far

| Signer | Race | Kill | Restore from backup | Clone |
|---|---|---|---|---|
| shrincsnet/bdk-dev wallet store (6c7e049) | safe | safe | 4 keys reused, forged in 376 s | 4 reused, forged in 261 s |
| andrepatta/hashsig C++ (9b5aed3), README example | 22 keys reused in 200 rounds, forged in 34 s | safe | 4 reused, forged in 101 s | 4 reused, forged in 44 s |
| Guard prototype in this repository (`adapters/bdk-guard`) | safe | safe | safe | safe |

On the live SHRINCSnet test network (blocks 0 to 3476, read on 14 December 2026) three of 359 keys with compact
signatures already have a one-time key that signed two different transactions. Counted forgery cost: 2^37 to 2^41
hash evaluations. Nothing was forged for those keys; see `results/watch-shrincsnet-0-3476.json`.

"Forged" means: from two or three public signatures, a signature on a new message that the BIP's reference verifier
and the signer's own verifier accept. Times are on 4 CPU cores, no GPU.
Restore and clone are documented as unprotected by both projects. The kit shows what that costs, and the guard shows
a way out.

The research this builds on (state management for hash-based signatures since 2016, RFC 10033, rollback protection,
crash consistency) is listed with what each source leaves open in [docs/PROPOSAL.md](docs/PROPOSAL.md).

## Layout

- `oracle/` finds reused one-time keys in a set of signatures, counts the exact forgery cost and forges.
  The judge is the BIP's own reference verifier.
- `schedules/` the things done to a signer: `race`, `crash`, `restore`, `clone`, `stuck_lock`.
- `adapters/` one small program per signer with three commands: `create`, `sign`, `verify`.
- `adapters/shrincsnet-mcp/` runs the SHRINCSnet MCP wallet server end to end against a stand-in chain: the same
  counter in sequence and from several callers at the same moment. See its README for the results.
- `adapters/bdk-guard/` two defences written against bdk-dev's `StateStore` trait: a state file that knows it was
  copied or restored, and the BIP state guide's "several sites, never below the highest" rule.
- `watch/` read-only scan of a P2MR test network for one-time keys that signed twice.
- `results/` raw output of every run quoted in the docs.
- `upstream/` fixes sent to the projects tested, kept as patches against the pinned commit.

## Run it

```
ci/run.sh
```

Needs Rust, Python 3, gcc and OpenSSL headers. It fetches the pinned reference implementation, builds everything and
runs the schedules that need no further third-party build (about one minute). The hashsig adapter needs a hashsig
build (CMake) and is not part of CI yet.

## Rules this project keeps

- Every key is a test key derived from a fixed public string. Never fund one.
- Nothing is sent to any network. The watcher only reads.
- No forged signature is ever produced for a key that is not ours. For keys seen on a public network the kit
  reports the cost only.
- Before reporting anything upstream, the affected project's issues and pull requests and the public findings at
  shrincs.review are checked, and earlier reports are credited.

## License

MIT
