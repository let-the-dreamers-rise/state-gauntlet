# state-gauntlet

A test kit for the signing state of SHRINCS signers.

SHRINCS (BIP 363, bitcoin/bips#2407) is the hash-based signature in both post-quantum proposals now discussed for
Bitcoin: [Waystone](https://delvingbitcoin.org/t/waystone-bitcoin-cryptography-upgrade-proposal/3789) and
[Hashstone](https://hashstone.org/). Its small stateful signatures are safe only while a signer never uses the same one-time key twice. Which key comes next is a
counter that the wallet keeps on disk. This kit runs a signer through the things that happen to disks and processes
(races, kills, restores from backup, clones) and checks one thing: did any one-time key sign two different messages.
When one did, the kit computes a signature on a message the signer never saw, so the result cannot be argued with.

**Status: prototype.** Measurements are from 14 and 26 December 2026. Results and their limits are in [docs/EVIDENCE.md](docs/EVIDENCE.md).
Sent upstream: the fix for the hashsig race ([andrepatta/hashsig#3](https://github.com/andrepatta/hashsig/pull/3), 19 December) and a tested
review of the counter guard proposed for the SHRINCSnet MCP wallet ([shrincsnet/web pull request 19](https://github.com/shrincsnet/web/pull/19#issuecomment-8106289454), 26 December).
Neither has an answer from a maintainer yet.

## What it found so far

| Signer | Race | Kill | Restore from backup | Clone |
|---|---|---|---|---|
| shrincsnet/bdk-dev wallet store (6c7e049) | safe | safe | 4 keys reused, forged in 376 s | 4 reused, forged in 261 s |
| andrepatta/hashsig C++ (9b5aed3), README example | 22 keys reused in 200 rounds, forged in 34 s | safe | 4 reused, forged in 101 s | 4 reused, forged in 44 s |
| Guard prototype in this repository (`adapters/bdk-guard`) | safe | safe | safe | safe |

The SHRINCSnet MCP wallet server is a third signer by other authors, tested through its own tools (26 December). With the counter guard
proposed for it, a repeated counter is refused when calls come one after another, and two or four calls at the same moment
get two or more spends with one counter accepted in 14 to 19 of 20 rounds. A 15-line lock gives 0 of 80; the pull
request's author confirmed this with his own harness and took the lock into the pull request (commit 30c4b6e). See
`adapters/shrincsnet-mcp`.

On the first SHRINCSnet chain (blocks 0 to 3476, read on 14 December 2026, retired on 23 December) three of 359 keys
with stateful signatures had a one-time key that signed two different transactions. Counted forgery cost: 2^37 to 2^41
hash evaluations. Nothing was forged for those keys; see `results/watch-shrincsnet-0-3476.json`. One of the three was
an accident its owner has described in public (shrincsnet/web issue 18); the other two are labelled stress tests. A
public census of that chain up to block 3095 (shrincs.review FND-020904) lists four reused keys, and this sampled scan
found two of them.

On the new chain (restarted under Hashstone on 23 December 2026; blocks 0 to 2084 read on 26 and 27 December) the
reader found 18,726 stateful signatures from 832 keys. The BIP reference verifier accepts every one, and no one-time
position was used twice. That is the expected result while no wallet signs there; see `docs/EVIDENCE.md` section 8.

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
- `watch/` read-only scan of a test network for one-time keys that signed twice. It reads both rule sets SHRINCSnet
  has run: the first chain's P2MR leaves, and Hashstone (`--hashstone`).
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
