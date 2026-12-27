# state-gauntlet: executed evidence, 14 to 26 Dec 2026

Everything below was run, not read. Source and raw results are in this repository.
All keys are test keys made from fixed strings. Nothing was sent to any network.

What changed between the two dates, so that each result can be read correctly:

- On 23 December 2026 the SHRINCSnet test network was restarted from its genesis block to run Hashstone (BIP 360 P2MR plus bip-tapscript-c2). The chain scanned in section 6 is retired and the public explorer no longer serves its transactions. The scan's result file stays in this repository.
- The wallets written for the first chain (the browser wallet, the MCP wallet tools, bdk-dev `feat/p2mr`) are switched off or must not be used on the new chain, because they place keys in leaf versions that now mean something else. Sections 2 to 5 test the SHRINCS signature and the state store underneath, which the restart did not change: SHRINCS itself is the same scheme under both rule sets, and the five signers were at the same commits on 26 December as on 14 December.
- Sections 7 and 8 are from 26 December.

## 1. What one reuse costs (exact count, not an estimate)

`oracle/cost.py` counts, for the SHRINCS stateful parameters (WOTS+C, 32 chains, w = 16, constant sum 240),
how many grinding hashes a forger needs once a one-time leaf has signed more than one message.

| Signatures on one leaf | Forgery work (hash evaluations) |
|---|---|
| 1 (correct use) | 2^128 |
| 2 (one reuse) | median 2^38, measured range 2^27 to 2^51 over 200 message pairs |
| 3 | median 2^24 (best 5% below 2^20, worst seen 2^34) |
| 4 | about 2^18 |

The grinder (`oracle/grind.c`) does 70 million hashes a second on this 4-core cloud machine, so the median
two-signature case (2^38.5 in `oracle/cost.py`'s sample) is about 1.5 hours here. No GPU was used.

Earlier work on this number (added 19 Dec). That two signatures from one Winternitz key allow practical forgeries
was shown for the checksum encoding by Groot Bruinderink and Hülsing (SAC 2017, eprint 2016/1042) and corrected by
Fluhrer (eprint 2023/1905), who found that the cost varies widely between message pairs. For the constant-sum
encoding with these parameters, L. Tajan of Project Eleven published a simulation on 4 December 2026: about 34 bits
"on average over the pairs", from 1,000 random pairs. Our count is exact for each pair and agrees with it:
`oracle/compare_published.py` over 1,000 pairs gives 2^33.5 when the success probability is averaged over pairs
(easy pairs dominate that average) and a median of 2^38.4, range 2^26.0 to 2^53.4
(`results/cost-two-signatures-1000-pairs.json`). So the cost claim is not new. What section 2 adds is the forgery
itself, accepted by two verifiers. We found no published executed forgery against a SHRINCS verifier (searched 19 Dec).

## 2. Forged signatures that real verifiers accept

`oracle/forge.py` plays a victim that signs with the same counter twice or three times, then forges a signature
on a message the victim never saw, using only the public key and the public signatures.

| Case | Work | Time | Reference verifier (shrincs-bip aba7b30) | bdk-dev Rust crate (6c7e049) |
|---|---|---|---|---|
| 3 signatures on one leaf | 2^27.7 | 3 s | accepts | accepts |
| 2 signatures on one leaf (cheapest of 200 candidate second messages, labelled as such) | 2^29.5 | 11 s | accepts | accepts |

Control: the forged signature is rejected for any other message. Reports: `oracle/forgery-q3.json`, `oracle/forgery-q2-pick200.json`.

Re-run on 26 December against the reference at its current commit (SHRINCS/shrincs-bip f1af5a7), because BIP 363 changed after the first run (since 17 December the leaf index of a stateful signature takes at most 4 bytes): both forgeries are found and accepted again, in 3 s and 12 s. Reports: `results/forgery-q3-ref-f1af5a7.json`, `results/forgery-q2-pick200-ref-f1af5a7.json`.

## 3. First real signer: andrepatta/hashsig (C++), commit 9b5aed3

Adapter `adapters/hashsig-cpp/signer.cpp` is the README's own "Stateful keys" example split into commands. The library is not patched.
Schedule `schedules/race.py`: several wallet processes sign different messages at the same moment.

| Setup | Rounds | Signatures released | Refused | One-time leaves reused | Forgery |
|---|---|---|---|---|---|
| README example, 2 processes | 100 | 177 | 23 | 1 | cost 2^36.5, not finished in the 500 s budget |
| README example, 4 processes | 200 | 547 | 253 | 22 (one leaf signed 3 messages) | forged in 34 s; accepted by the reference verifier and by hashsig's own verifier |
| Same, with the opt-in `advisorylock` wrapper | 200 | 200 | 600 | 0 | none possible |

Honest reading: hashsig's README says to wrap the store in the advisory lock to exclude other processes, so this is an
unsafe default plus an example that omits the lock, not an undocumented bug. The kit shows the difference by execution.

Prior-art check done before any report (14 Dec):

- hashsig tracker: issue #1 already reports the C++ `fsync` versus `F_FULLFSYNC` gap on macOS (found independently here, so it is NOT claimed); issue #2 (closed, not planned) covers a `Close()` race inside the lock wrapper and assumes the lock is in use. No issue or pull request covers the default path. No pull requests exist.
- shrincs.review (AI review swarm, about 1,700 findings when read on 14 Dec, none filed upstream): FND-014629 (octal-crypto, 13 Dec, accepted) already claims that concurrent `Sign` calls in hashsig reuse leaves, from reading the code at an older commit. It was not executed. So the claim itself is NOT ours. What is ours: the measured rate on the README example, the forged signature two verifiers accept, the creation race (four processes creating one key all succeed), the fix and the tests. The pull request text credits FND-014629 and FND-007179.

### The fix (sent 19 Dec 2026: andrepatta/hashsig#3)

Pull request: https://github.com/andrepatta/hashsig/pull/3 (opened 19 December 2026). As of 26 December it has no review and no comment; the repository's last commit is from 11 December. The same change is kept here as `upstream/hashsig/default-cross-process-lock.patch`: 13 files, +588 −6, against 9b5aed3, in C++ and Go together as the project's rules ask. The file store now takes an exclusive kernel lock around read-advance-write and around key creation.

| Check | Before the fix | After the fix |
|---|---|---|
| New C++ tests (4 processes sign, 4 processes create) | both fail | pass, 17/17, five runs |
| New Go tests (same two) | both fail (25 of 100 signatures, counter 35; "created 4") | pass |
| Project test suite, g++ and clang++, warnings as errors | | 10/10 each |
| AddressSanitizer + UBSan, ThreadSanitizer (g++) | | 10/10 each |
| `go vet`, `gofmt`, `go test`, `go test -race` | | clean |
| Race schedule, 4 processes, 200 rounds | 22 leaves reused | 800 signatures, 0 refused, 0 reused |

## 4. The custody cases: restore, clone, kill (executed on two signers)

Schedules: `restore.py` (back up the state, sign 4 more, restore the backup, sign 4 more), `clone.py` (copy the device, both copies sign 4), `crash.py` (SIGKILL at a random moment, 120 rounds), `stuck_lock.py` (kill, then check the wallet can still sign).
Signers: shrincsnet/bdk-dev wallet store `FileStateStore` at 6c7e049 through a small adapter that reserves and signs the way the wallet does; hashsig C++ before and after the fix.
Every forgery below used exactly two signatures on one leaf, with no selection of favourable messages, on 4 CPU cores.

| Signer | Race | Kill | Restore from backup | Clone |
|---|---|---|---|---|
| bdk-dev wallet store | 0 reused in 100 rounds of 4 | 0 reused | 4 leaves reused; forged in 376 s; reference and bdk verifiers accept | 4 reused; forged in 261 s; both accept |
| hashsig C++ | 22 reused (section 3) | 0 reused | 4 reused; forged in 101 s | 4 reused; forged in 44 s |
| hashsig C++ with the fix | 0 reused | 0 reused | 4 reused; forged in 4 s | 4 reused; forged in 47 s |

Reading:

- Both signers are safe against a process kill. bdk-dev is also safe against races.
- Neither signer we ran has any defence against a restored or copied state file. Each one says so in its docs ("never copy", "exclude from backups"). For a custodian that sentence is the whole problem: backups, VM snapshots, failover to a standby and disaster-recovery drills all restore or copy state. One restore plus four routine signatures gave a forgeable key in one to six minutes on a laptop-class machine.
- The fix for races does not help here, and it does not claim to.
- Prior art: the review swarm noted by reading that hashsig's Go code re-reads the counter "with no rollback check" (FND-005144, accepted) and that two other libraries have no test for a restored state (FND-005501, FND-005890). None built or ran a signer. FND-005144 includes a Python model of hashsig's reload path on which its author forged a one-time signature in 70,714 hash trials; the Go and C++ code itself was read, not run. Among the 34 swarm findings that mention restore, backup, rollback, snapshot or clone, none is about restoring the BDK wallet store, whose documentation already says it is unprotected.

### bdk-dev after a kill: documented behaviour, measured (NOT claimed as a bug)

After the 16th kill in `stuck_lock.py`, a `<pubkey>.lock` file stayed behind and the wallet refused every later signature (`Locked`), with no fall-back to stateless signing. The source says this is on purpose (`FileStateStoreError::Locked`: the lock is left "on purpose: whether the counter was consumed is unknown", to be removed by hand). So this is a design choice, not a defect, and no issue is filed for it.
What the kit adds is the measurement (one kill in about sixteen at a random moment makes the key unusable until an operator steps in; hashsig never got stuck: 185 kills in its default build, 187 with the kernel lock of pull request 3) and an argument worth offering to the maintainers: the state update is an atomic rename and the counter is returned only after it, so a kernel-released lock would be equally safe without the manual step. That is a suggestion for later, after the restore work, and only if they want it.
Checked 14 Dec: bdk-dev issues (10 open; #15 is about `mark_exhausted` racing `reserve`), pull requests (0 open, 5 closed, none about the lock) and the review swarm's findings on this store (none about a kill leaving the lock).

## 5. A defence that was built and run the same day (prototype)

`adapters/bdk-guard/src/guard.rs`, about 300 lines of Rust written against bdk-dev's own `StateStore` trait, so it can be offered upstream. Two independent layers:

- **Self-identifying state file.** The state file records its own inode number and birth time. A file that was copied, restored from an archive or put back from a backup is a new file, so the record no longer matches; the signer then marks the key exhausted and signs on the stateless path. No second device needed. It uses a kernel lock, so a kill never leaves the key locked.
- **Second site with the "use the higher counter" rule.** This is the Redundancy rule of the SHRINCS state guide (bitcoin/bips#2407, `docs/state.md`), which no signer we read implements. A counter is used only when both sites handed out exactly that counter to this signer, which stays correct when either site is rolled back or copied and when several processes sign at once. In the runs the second site is a directory outside the device, standing in for a TPM counter, an HSM or a second host.

Same schedules, same oracle:

| Store | Restore from backup | Clone | Race (100 rounds of 4) | Kill |
|---|---|---|---|---|
| bdk-dev `FileStateStore` (today) | 4 leaves reused, forged | 4 reused, forged | 0 reused | 0 reused; wallet stuck after kill 16 |
| Self-identifying file | 0 reused; the 4 signatures after the restore are stateless | 0 reused; the copy signs stateless | 0 reused, 0 refused | 0 reused; never stuck in 200 kills |
| Second site outside the device | 0 reused; all 13 signatures stay compact | 0 reused; all stay compact | 0 reused | not run yet |
| Second site copied together with the device (negative control) | 4 reused; forged in 2 s | 4 reused; forged in 14 s | | |
| Self-identifying file plus second site copied with the device | 0 reused | 0 reused | | |

A limit of the guard's kill run: all 120 kills landed before the counter was reserved (0 counters burned; the bdk-dev run burned 2), so the window between reserving a counter and releasing the signature was not hit in that run.

What this does NOT cover, stated plainly:

- A rollback below the filesystem (VM snapshot, block-level disk image, LVM, ZFS or btrfs rollback) brings inode and birth time back too, so the self-identifying file cannot see it. Only a site outside the snapshot can (TPM counter, HSM, second host, or the VM generation ID that hypervisors expose). That is funded work, not done.
- The negative control row is the proof that a second site only helps if it really sits outside the backup.
- Both layers catch operational mistakes, not an attacker who can write to every site.
- Prior art: Rigidity/rue-shrincs checks, in memory while the store is open, that the file it writes is still the file it opened. The persistent record across restarts and the two-site rule as code were not found in any of the six code bases read, which are the five signers and the BIP reference implementation (grep for inode, birth time, machine id and VM generation id on 14 Dec). No claim of being first.

## 6. It already happened on the first SHRINCSnet chain (read-only scan, 14 Dec, 20:17 UTC)

`watch/scan.py` downloaded the confirmed transactions of SHRINCSnet (blocks 0 to 3476, the network was four days old; this chain was retired on 23 December) from its public explorer. `watch/chainwatch` checked every P2MR spend with bdk-dev's own `verify_p2mr_input` and recovered the exact message of each compact (stateful) signature. Nothing was signed or sent.

| | |
|---|---|
| Blocks read | 3,477, of which 1,788 hold transactions |
| Transactions read | 11,078, of which 10,101 spend a P2MR output |
| Verified compact signatures | 1,693, from 359 keys |
| Keys with a one-time key that signed two different transactions | **3** |

| Key (first bytes) | One-time key | Transactions | Counted forgery cost |
|---|---|---|---|
| 8891d7e47171a6ac | height 252, index 0 | 95fe5cca… and 8e3a9930…, both in block 3270 | 2^37.1 (about 35 minutes on our 4 cores) |
| a8ae6188ed802771 | height 254, index 1 | cb1e2233… in block 2811, 9157bc0f… in block 2827 | 2^38.9 (about 2 hours) |
| 05e2bc9a013b154e | height 252, index 0 | 78db81df… and ccbec0e1…, both in block 2692 | 2^41.2 (about 10 hours) |

We did NOT forge for these keys. They belong to other people, even on a test network. Full transaction ids are in `results/watch-shrincsnet-0-3476.json`.

What is known about the cause (added 26 Dec, corrected 27 Dec):

- The second key is explained by its owner. [shrincsnet/web issue 18](https://github.com/shrincsnet/web/issues/18) reports that a script called the MCP wallet's `wallet_send` twice with counter 0 and names the same two transactions. Leaf height 254, index 1 is counter 0 of the tree that wallet creates. The scan had flagged the pair on its own.
- The first and third keys are stress tests. In each pair the two transactions carry a data output reading `SHRINCSBOOK:STRESS:memory:naive_reuse` and `SHRINCSBOOK:STRESS:memory:first_spend`. The labels were in our own saved copies and we did not read them until 27 December; an earlier version of this file called these two keys unexplained. Of our three, one is an accident and two are deliberate.
- After the 14 December scan we found a blind spot in our own reader: for hybrid keys it could not recover the signed message, so a hybrid reuse would have gone unseen. It is fixed (commit b2bd764). Re-reading the saved scan gives the same report byte for byte: 32 hybrid signatures, none on a repeated position.

Limits, stated plainly:

- It is a lower bound. 903 blocks carry stress-test traffic (hundreds of 5.7 KB stateless spends each, about 561,000 transactions); reading them through a public explorer would have loaded it for hours, so only the first page of each was read. A full census needs our own node.
- 10,571 inputs use leaf forms the pinned wallet verifier has no template for (mostly 500-key stress scripts). Their 10,303 elements that are encoded like compact signatures show no repeated position under one script, but they were not verified against a key.
- Prior art, corrected 27 Dec: shrincs.review FND-020904 (reported 14 Dec, accepted 15 Dec) is a census of every transaction in blocks 0 to 3095: 589,979 transactions and 349,208 stateful signatures. It lists four reused keys with transactions and counted costs of 2^38.9 to 2^43.6: the issue-18 accident, two labelled stress tests, and one unlabelled pair in block 2984. Our sampled scan found two of the four (the accident and the stress test in block 2692), missed the two in blocks 2982 and 2984, which are crowded blocks it only samples, and found one more labelled stress test at block 3270, after the census ends. When we first read that finding on 14 December it was unreviewed and we noted that it gave no keys or transactions; it gives them now. The census is its author's work. This scan adds the blocks after 3095 and shows what sampling through a public explorer costs: it missed half.

## 7. A third signer, and a fix that was tested instead of trusted (26 Dec)

Issue 18 above led to a guard in the MCP wallet server (shrincsnet/web pull request 19, by the issue's reporter): before signing, read the counters already visible in the wallet's own spends and refuse one that was used. `adapters/shrincsnet-mcp` runs the real server (`mcp/server.mjs` and its wasm wallet core) through its own tools against a stand-in explorer and node that hold a small chain in memory and reject double spends as a node does. Every accepted transaction was verified again with bdk-dev's `verify_p2mr_input`.

| Build | Same counter again, one call after another | Same counter from 2 or 4 callers at the same moment (20 rounds per row, 4 rows) |
|---|---|---|
| main (198d9a0) | signed again in every step | two or more accepted in 15 to 20 of 20 rounds |
| pull request 19, first commit (2420d67) | signed again while the first spend is only in the mempool (the bug a reviewer found by reading); refused otherwise | 10 to 20 of 20 |
| pull request 19, head (a543f58) | refused in every case: mempool only, after confirmation, below the highest counter, hybrid wallet, last counter | **14, 16, 19 and 19 of 20**; 68 of 83 keys end with a reused one-time key |
| head plus a 15-line lock (`upstream/shrincsnet-web/one-at-a-time.patch`) | refused | **0 of 80**; one transaction accepted per round |

Counted forgery cost from the accepted signatures on a543f58: 2^30.6 to 2^49.5 hash evaluations where two were accepted, 2^16.3 to 2^27.6 for three, 2^14.2 to 2^21.2 for four.

Reading:

- The guard is right as far as its author tested it, and it passes the mempool-only path that its author listed as not tested. The gap is the one a reader does not see and a schedule finds in minutes: read, then sign, then broadcast is not atomic.
- Sent upstream as a [review comment on pull request 19](https://github.com/shrincsnet/web/pull/19#issuecomment-8106289454) on 26 December, with the patch. The pull request's author [replied the same day](https://github.com/shrincsnet/web/pull/19#issuecomment-8106693262). He reproduced the overlap with a separate harness of his own (the real server and wasm core against an in-memory stand-in): 15, 14, 19 and 18 of 20 rounds at a543f58 for two and four callers with and without explorer lag, and 0 of 20 in every row after taking the lock as commit 30c4b6e, credited to this review. He also fixed the counter-64 message. His stated limits: his stand-in does not verify signatures, and he did not run state-gauntlet or check the forgery cost figures. The repository's maintainers have not reviewed the pull request.
- Limits: the lock covers one server process. Signing with `broadcast: false` twice still reuses a counter, which the pull request documents. The wallet tools are switched off on the live server since the restart, so this concerns code that will be reworked for Hashstone; the question it answers does not depend on the leaf rules.
- Not ours: the report (issue 18), the guard (pull request 19) and the shadowed-variable bug in its first commit (found by a reviewer). Ours: the executed runs, the same-moment gap, the lock and its test.

## 8. The new chain, read with the new rules (26 Dec)

`watch/chainwatch --hashstone` finds 48-byte keys in leaves of version 0xc2, in P2MR and Taproot spends, and computes the BIP 342 signature message with `key_version` 3, as bip-tapscript-c2 specifies. `watch/judge.py` then gives every signature to the BIP reference verifier (SHRINCS/shrincs-bip f1af5a7) with the context `bitcoin/tapscript`. Both were written on 26 December, three days after the restart. The reference is the judge here because the wallet library the first reader used (bdk-dev 6c7e049) predates the shorter index field and cannot read stateful signatures deeper than 32 levels, which are most of the signatures on the new chain.

| New SHRINCSnet chain, read 26 to 27 Dec 2026 (UTC) | |
|---|---|
| Blocks read | 0 to 2084 (1,643 with transactions besides the coinbase) |
| Transactions read | 27,366: 22,358 spend a P2MR output, 4,919 spend a Taproot output through a 0xc2 leaf |
| Stateful SHRINCS signatures found | 18,726, from 832 keys |
| Accepted by the reference verifier for a key in their own leaf | 18,726 (none left unverified) |
| Deeper than 32 levels (unreadable for the 14 December reader) | 12,712 (68%); depths run from 1 to 100 |
| Stateless SHRINCS signatures, counted by encoding | 1,303 |
| Keys with a one-time position used twice | 0 |
| Not read | about 59,000 transactions in 428 blocks with more than 60 transactions each (only the first page of each, 25 transactions, is read, as in section 6), and 9 transactions whose spent output could not be fetched |

So the result is a lower bound, as in section 6. It is also the expected result: no wallet signs on this chain yet, the spends come from the node's test framework, and a script that keeps its counter in memory for one run has no state to lose. The number worth having is the other one: three days after a consensus-rule change, an outside reader checks every stateful signature on the chain against the BIP's own verifier and none fails. Summary in `results/watch-hashstone-0-2084.json`.

This is the reader of section 6 with a second rule set (about 130 lines of Rust and 80 of Python). The schedules, adapters and oracle needed no change. Five of these transactions are kept in `watch/fixtures/` and checked on every CI run.

## 9. What reading showed about signers not yet executed

- shrincsnet/web browser wallet: IndexedDB with strict durability and a cross-tab lock; backups leave state out on purpose and a restored key signs statelessly. This is the best restore behaviour seen so far, at the price of 5,777-byte signatures for the rest of the key's life.
- Rigidity/rue-shrincs (a Chia project, not Bitcoin): locked, identity-checked counter file.

## 10. Not done yet

- Power-loss schedule (needs a fault-injecting filesystem), the browser wallet, ledger_shrincs, shrincs-cpp, hashsig Go through the kit.
- The restore defence beyond the prototype: rollback below the filesystem, real TPM and HSM back ends, and offering it to the BDK maintainers.
- A repository maintainer's answer. None has come yet on the hashsig pull request (sent 19 Dec). At shrincsnet/web the pull request's author confirmed and adopted the fix on 26 Dec (section 7); its maintainers have not reviewed it.
- An adapter for a wallet that signs Hashstone spends. None exists yet (SHRINCSnet notes, 26 Dec); until one does, the node's test framework is the only signer.
- A census of the new chain from our own node instead of the public explorer.
