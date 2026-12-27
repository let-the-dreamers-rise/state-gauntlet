# state-gauntlet: keeping SHRINCS signing state safe through backups, failover and restores

Application to the Galaxy Bitcoin Quantum Readiness Initiative. Priority area: tooling for wallet and custodian migration.
Applicant: Ashwin Goyal (GitHub `let-the-dreamers-rise`), individual, India. Ask: USD 42,000 over 26 weeks, paid by milestone. All work open source (MIT).
Every number below was measured on the date given. Raw results and the code that produced them are in this repository. Last updated 27 December 2026.

## The short version

Two soft-fork proposals for a post-quantum Bitcoin are being argued over at the same time: Waystone (Delving Bitcoin, 17 December 2026, the revision of the 7 December design) and Hashstone (19 December, running on the SHRINCSnet test network since 23 December). They disagree on which keys an output may hold. They agree on the hash-based signature. Both use SHRINCS (BIP 363, bitcoin/bips#2407), and both leave every wallet the same choice for every signature: a stateless signature of 5,777 bytes that is always safe, or a stateful one from 548 bytes, about a tenth of the size, that is safe only while the signer never uses the same one-time key twice. Which key comes next is a counter on disk.

Each proposal says who may use the small one in a sentence or two. Waystone: "Signers that can reliably manage state, can use an optimized signing path". Hashstone's draft BIP: "Signers that cannot guarantee their state is never rolled back should use the stateless form". Neither says how a wallet author or a custodian finds out which kind of signer they are. A custodian restores disks, fails over to standbys and runs recovery drills as routine. This project is the test that answers that question, and a defence for the signers that fail it.

On 14 December 2026 we took the SHRINCS state store of the BDK fork written for SHRINCSnet, signed nine times, restored a backup taken four signatures earlier, and signed four more times. Four one-time keys were now used twice. From two public signatures on one of them we computed a signature on a message the wallet never saw, in 376 seconds on four CPU cores. The BIP reference verifier and the BDK verifier both accept it.

It also happens without any attacker. On the first SHRINCSnet chain (retired on 23 December) an accepted public finding, shrincs.review FND-020904, read every transaction in blocks 0 to 3095 and lists four keys whose one-time key signed two different transactions. Two are labelled stress tests, one is unexplained, and one has been explained in public by its owner: a script called the test network's wallet tool twice with the same counter ([shrincsnet/web issue 18](https://github.com/shrincsnet/web/issues/18)). That is the accident this proposal is about, described by the person it happened to. Our own reader, written the same day, sampled blocks 0 to 3476 with the wallet's own verifier and found three such keys among 359: the accident, one of the labelled tests, and another labelled test at block 3270, after the census ends. It missed two that sit in crowded blocks it only samples, which is why Milestone 3 reads from our own node. The counted forgery cost for our three is 2^37 to 2^41 hash evaluations. We did not forge for them: those keys belong to other people.

A point fix does not close it. That issue led to a guard in the wallet tool (pull request 19, by its reporter). On 26 December we ran the tool with the guard end to end: it refuses every repeated counter sent one after another, and when two or four calls arrive at the same moment, two or more spends with one counter are accepted in 14 to 19 of 20 rounds. A 15-line lock on top brings that to 0 of 80. We sent the result and the patch as a [review comment on that pull request](https://github.com/shrincsnet/web/pull/19#issuecomment-8106289454). Its author reproduced the gap with a harness of his own (14 to 19 of 20 rounds before, 0 of 20 after) and took the lock into the pull request with credit the same day ([his reply](https://github.com/shrincsnet/web/pull/19#issuecomment-8106693262), commit 30c4b6e).

Nobody did anything wrong in the BDK fork's code. Its documentation says "never restore, never copy". That sentence is the entire defence in the two signers we ran. The one signer we read that survives a restore, the SHRINCSnet browser wallet, does so by leaving state out of backups and signing 5,777-byte stateless signatures for the rest of the key's life. A custodian today chooses between a rule it cannot follow and about ten times the bytes.

The timing is the reason to fund this now. SHRINCSnet's own notes say that no wallet signs Hashstone spends yet: the wallets written for the first chain are switched off, and spends are built with the node's test framework. Every wallet for the new rules, and with it every state store, is about to be written. Tests cost least before that code ships.

The applicant has had findings on the BIP 360 reference implementation accepted before. [bitcoin/bips#2273](https://github.com/bitcoin/bips/pull/2273), two fixes to the reference implementation of BIP 360 found by differential testing, was opened at the request of BIP 360 co-author Ethan Heilman, ACKed by co-author Hunter Beast (cryptoquick) and by Jon Atack, and merged by Jon Atack on 21 September 2026. BIP 360 (P2MR) is the output type both proposals build on.

This grant pays for three things: a test kit that makes any signer prove what happens to its state under restore, clone, failover, crash and power loss; a tested defence that wallets and custodians can adopt; and the fixes sent upstream.

## What already exists (unpaid, done before applying)

| Date | Result | Where |
|---|---|---|
| 14 Dec 2026 | Exact forgery cost once a one-time key signs twice: median 2^38 hash evaluations, range 2^27 to 2^51 over 200 message pairs; three signatures: median 2^24, worst case seen 2^34. One signature: 2^128. This agrees with a published estimate for these parameters (Project Eleven, 4 Dec 2026: about 34 bits averaged over 1,000 simulated pairs [9]): averaged the same way our exact count gives 2^33.5, and the typical pair costs 2^38.4. | `oracle/cost.py`, `oracle/compare_published.py` |
| 14 Dec 2026 | Forged signatures from two and from three signatures, accepted by the BIP reference verifier (shrincs-bip aba7b30) and by the BDK fork's Rust verifier (bdk-dev 6c7e049). 70 million hashes per second on 4 cores, no GPU. Re-run on 26 Dec against the reference at its current commit (f1af5a7), after the BIP changed the signature encoding: the reference accepts both again. | `oracle/`, `results/` |
| 14 Dec 2026 | andrepatta/hashsig (C++ and Go, 9b5aed3): the README's own example reuses 22 one-time keys in 200 rounds when four processes sign at once; forged signature in 34 s. Fix written in both languages with tests that fail before and pass after; sent as [andrepatta/hashsig#3](https://github.com/andrepatta/hashsig/pull/3) on 19 Dec. | `upstream/hashsig/` |
| 14 Dec 2026 | Restore and clone on two signers (bdk-dev state store, hashsig): 4 keys reused in every run; forged from exactly two signatures in 4 s to 376 s. Kill at a random moment: safe on both. | `schedules/`, `results/` |
| 14 Dec 2026 | Defence prototype against the BDK fork's own `StateStore` interface, about 300 lines: restore, clone, race and kill all give 0 reuse. A negative control shows where it stops working. | `adapters/bdk-guard/` |
| 14 Dec 2026 | Read-only scan of the first SHRINCSnet chain, blocks 0 to 3476: 3 of 359 keys with stateful signatures had a reused one-time key (forgery cost 2^37 to 2^41): one accident and two labelled stress tests. A sample, not a census: FND-020904 lists four reused keys for blocks 0 to 3095, and this scan found two of them. | `watch/`, `results/watch-shrincsnet-0-3476.json` |
| 26 Dec 2026 | A third signer by other authors, the SHRINCSnet MCP wallet server (shrincsnet/web), driven through its own tools against a stand-in chain. Main branch (198d9a0): the same counter is signed again in every step. With the proposed guard (pull request 19, a543f58): every sequential repeat is refused; two or four calls at the same moment get two or more transactions accepted in 14 to 19 of 20 rounds, and 68 of 83 keys end with a reused one-time key. With a 15-line lock: 0 of 80 rounds. The pull request's author confirmed this with his own harness and adopted the lock (commit 30c4b6e, 26 Dec). | `adapters/shrincsnet-mcp/`, `results/shrincsnet-mcp/` |
| 26 Dec 2026 | Chain reader ported to Hashstone's rules three days after the network restarted under them. Blocks 0 to 2084 of the new chain: 18,726 stateful signatures from 832 keys, every one verified against its key, and no one-time position used twice in the 27,366 transactions read (a lower bound: 428 crowded blocks are only sampled). | `watch/`, `results/watch-hashstone-0-2084.json` |

Credit where it is due. The claim that hashsig reuses keys under concurrent signing was first made by the shrincs.review review swarm from reading the code (FND-014629, 13 Dec), and the swarm also noted that hashsig has no rollback check (FND-005144); that finding ran a Python model of the reload path and forged a one-time signature on the model. Neither built or ran the signer itself, and neither was filed with the maintainer. The census of reused keys on the first chain is FND-020904's, not ours. A macOS `fsync` gap we found independently was already hashsig issue #1, so we do not claim it. One behaviour we first took for a BDK bug (a kill can leave the key locked) is documented by its authors as deliberate, so we report it only as a measurement. The missing counter guard in the MCP wallet was reported by the person it happened to (shrincsnet/web issue 18) and the guard is theirs (pull request 19); a reviewer found a bug in its first commit by reading, which our run reproduced. Ours are the executed runs, the same-moment gap and the lock.

## The state-safety profile so far (draft, filled in from the runs above)

Milestone 1 publishes this table for every signer and every rule. This is what it looks like with the runs that exist. "Fails" always means one-time keys were reused in an executed run, not a judgement about the code.

| Rule, and where it is written | Schedule | bdk-dev state store | hashsig | SHRINCSnet MCP wallet | Guard prototype |
|---|---|---|---|---|---|
| The counter is stored before the signature leaves (state guide, "Store-then-Sign"; RFC 10033 section 4) | Kill at a random moment, 120 rounds | Holds | Holds | Keeps no state of its own | Holds |
| Only one signer advances a counter at a time (RFC 10033 section 4) | 2 or 4 signers at the same moment | Holds, 100 rounds | Fails by default: 22 keys in 200 rounds. Holds with pull request 3 | Fails on main (15 to 20 of 20 rounds) and with pull request 19 before the lock (14 to 19). Holds with the lock, now part of that pull request: 0 of 80 | Holds, 100 rounds |
| State that was put back or copied is never signed from (state guide, several sites and never below the highest; RFC 10033 on backups) | Restore a backup; clone the device | Fails: 4 keys, forged | Fails: 4 keys, forged, with or without pull request 3 | Left to the caller; the chain check sees broadcast transactions only | Holds; fails only in the negative control, as it should |
| The key is still usable after a crash | Kill, then sign | Locked after the 16th kill, by design | Never locked in 185 kills | Not applicable | Never locked in 200 kills |
| Writes survive power loss | Not run yet (Milestone 1) | | | | |
| Rollback of a whole machine or disk | Not run yet (Milestone 2) | | | | |

## Disclosure and maintainer response so far

On the applicant's earlier application, in August, the council's one question was whether the findings had been disclosed to the maintainers and how they reacted. The plain answer for this project on 27 December 2026: everything is disclosed in public with a tested fix. One of the two reports was confirmed and adopted the same day by the author of the pull request it reviews. No repository maintainer has answered either report yet.

| Project | What was sent | When | Response |
|---|---|---|---|
| andrepatta/hashsig | [Pull request 3](https://github.com/andrepatta/hashsig/pull/3): a cross-process lock in C++ and Go, with tests that fail before and pass after | 19 Dec | None. No review, no comment. The repository's last commit is from 11 Dec, and another contributor's pull request from 26 Dec is also unanswered. |
| shrincsnet/web | [Review comment on pull request 19](https://github.com/shrincsnet/web/pull/19#issuecomment-8106289454): what holds, the same-moment gap, the lock patch | 26 Dec | The pull request's author [replied the same day](https://github.com/shrincsnet/web/pull/19#issuecomment-8106693262): he reproduced the gap with his own harness (14 to 19 of 20 rounds before, 0 of 20 after), took the lock into the pull request with credit (commit 30c4b6e) and fixed the message we flagged. He states that he did not run state-gauntlet or check the cost figures. He is a contributor; the repository's maintainers have not reviewed the pull request since it was opened on 13 Dec. |
| shrincsnet/bdk-dev | Nothing filed. Restore and clone are documented there as unprotected, so there is no bug to report. The defence is offered as a pull request in Milestone 2. | | |
| BIP 363 state guide | Nothing filed yet. Executable test cases for its rules are proposed in Milestone 4. | | |

The findings behind the August application did get an answer. They were sent to the BIP 360 authors by email, opened as [bitcoin/bips#2273](https://github.com/bitcoin/bips/pull/2273) at Ethan Heilman's request, ACKed by Hunter Beast (cryptoquick) and Jon Atack, and merged on 21 September 2026. That is a maintainer's response to the earlier work on BIP 360. It is not a statement by anyone about this project.

We are applying without waiting for an answer on the two newer reports because none of the measurements depends on one, and because the wallets these tests are for are being written now. Any reply will be forwarded to the council and recorded in the repository.

## Why this is the custody problem

The SHRINCS state guide (BIP 363, `docs/state.md`, re-read on 26 December at SHRINCS/shrincs-bip f1af5a7) is clear: state "must not" live only on a standard filesystem, and a careful signer keeps the counter at several sites and never signs below the highest one. It is still prose. On 14 December none of the five signers we read (bdk-dev, hashsig, the SHRINCSnet browser wallet, rue-shrincs, hashsigs-rs) implemented that rule, and we found no test that checks it. Each stores one counter in one file or one browser database and tells the user not to restore it. On 26 December all five were at the same commits. The new node implementations for Hashstone do not fill the gap: by SHRINCSnet's notes the wallet of the reference node (bitcoin-hashstone/bitcoin pull request 7) cannot sign SHRINCS spends, and rbitcoin (read at 128c875) only verifies.

For a person with a hardware wallet that may be good enough. For an institution it is not:

- Backups, VM snapshots and disk images exist precisely so that state can be put back.
- A hot standby that takes over holds a copy of the counter that is a few signatures old.
- A recovery drill restores production state on purpose.
- The stateful signatures (from 548 bytes) are the ones a custodian wants; the safe fallback is 5,777 bytes per signature forever after.

Keeping the counter inside an HSM moves the problem without removing it: HSM clusters replicate and restore their contents too. NIST handles this for LMS and XMSS (SP 800-208) by forbidding the key from ever leaving one hardware module. A Bitcoin key that can be regenerated from a seed backup cannot adopt that rule. So the rule has to become code and tests that a custodian can run against its own setup.

## What research already says, and what it leaves open

Read at the source on 19 December 2026. Numbers in brackets refer to the list at the end. None of this is our result; it is the ground the project stands on, and the last column is the part that is missing.

| Source | What it established | What it leaves open |
|---|---|---|
| McGrew, Kampanakis, Fluhrer, Gazdag, Butin, Buchmann, 2016 [1] | The failure classes of stateful hash signatures: state that is not written before it is used, a restored or copied key file, a cloned virtual machine. Proposes reserving counter ranges and combining stateless with stateful signing, an idea SHRINCS uses in its own way (a stateless fallback beside the stateful tree). | No way for a signer to notice that its state was restored or copied, and no test method. |
| ETSI TR 103 692, 2021 [2] | The same list for operators: restart, delayed write, several signers, back-up and restore, cloning. | It says it "does not suggest mitigations" for back-up and restore, advises against cloneable virtual machines, and notes that the specifications have no method to detect earlier reuse. |
| NIST SP 800-208, 2020 [3] | Stateful hash signatures only inside one hardware module; key export forbidden. | Does not fit a wallet that is recovered from a seed. |
| RFC 10033, IETF, September 2026 [4] | State updates should be atomic, consistent, isolated and durable; a rollback-resistant counter is hard to build in software alone; a verifier that can see every signature can detect reuse. | Requirements in prose, no conformance test. Our schedules are those requirements as runs (race is isolation, kill and power loss are atomicity and durability, restore and clone are the backup rules), and on a blockchain every signature is public, which is what the chain watcher uses. |
| Groot Bruinderink and Hülsing, 2017 [5]; Fluhrer, 2023 [6] | Two signatures from one Winternitz key allow practical forgeries; the cost varies widely from one message pair to the next. | Both study Winternitz keys with a checksum, as in LMS and XMSS. SHRINCS uses the constant-sum encoding. |
| Project Eleven, 2026 [7] [8] [9] | A review of SHRINCS (28 Aug) says the stateful design moves risk to wallets and custodians and names the same cases we test: rollback of a hardware wallet, restore of a cloud backup, failover between HSMs. It argues that stateful signing should not be the standard path for wallets. A second article (4 Dec) estimates about 34 bits after reuse. CUTS (Oct) is a different scheme built to survive a second signature: at 1,424 bytes it keeps 128 bits. | In the two articles no signer is run and no forgery is produced, and none of the three offers a test or a defence for SHRINCS signers. Their diagnosis is ours. If Bitcoin adopts SHRINCS, as both current proposals have it, this grant is the work that diagnosis asks for. |
| Parno et al. (Memoir), 2011 [10]; Strackx and Piessens (Ariadne), 2016 [11]; Matetic et al. (ROTE), 2017 [12] | A machine cannot protect its own storage against rollback without a trusted counter or the help of other machines. ROTE does it with a group of machines that vouch for each other's counters instead of a hardware counter. | Built for TPM-backed modules and SGX enclaves, not present in any wallet we read. Milestone 2 applies these designs to the wallet's state store instead of inventing one. |
| Ristenpart and Yilek, 2010 [13] | Replaying a virtual machine snapshot exposed a TLS server's DSA signing key. Snapshot rollback breaking signature keys in deployed software has been a measured fact for sixteen years. | Motivates the machine-level schedules in Milestone 2. |
| Pillai et al., 2014 [14]; Rebello et al., 2020 [15] | 60 crash vulnerabilities in 11 widely used applications; none of five major applications handled a failed `fsync` adequately on three Linux file systems. | Careful authors get durability wrong. The power-loss schedule in Milestone 1 follows their method: replay the writes and drop what was never synced. |

One more kind of evidence comes from production. Ethereum validators have had the same obligation since 2020: never sign two conflicting messages, enforced by a local slashing-protection database. Professional operators broke it through exactly the operations listed above. Staked lost 75 validators in February 2021 after turning off persistence of that database [16]. RockLogic lost 11 in April 2023 when keys were live in two clusters after a failover [17]. Launchnodes lost 20 in October 2023 when a fallback was started while the original was still running [18]. There the price was on the order of one ETH per validator, and it happened although Ethereum has had a standard format for moving that database between machines since 2020 (EIP-3076). With SHRINCS the price is a key anyone can forge for, and the state guide defines no such format.

## What Galaxy's funding delivers

Hours are the applicant's own. Rate USD 60 per hour. Each milestone ends with public artifacts that can be checked without trusting a report.

### Milestone 1: the kit, public and running. Weeks 1 to 4. 100 hours. USD 6,000 plus USD 600 equipment.

- state-gauntlet v0.1 with CI: adapters for bdk-dev, hashsig (Go and C++), the SHRINCSnet wallets (browser and MCP) and one more signer. That one is the first wallet that signs Hashstone spends if one exists by then; otherwise ledger_shrincs in the Ledger emulator or rue-shrincs.
- Six schedules per signer: race, kill, power loss (writes that were never synced are dropped, the method of [14]), restore, clone, stuck lock.
- State-safety profile v0: each rule of `docs/state.md` and each requirement of RFC 10033 section 4 [4] mapped to a test, and a public table of which signer passes which.
- Every finding so far filed upstream with a tested fix (done for hashsig and the MCP wallet), and each maintainer's answer recorded in the repository, whatever it is.

**Checkpoint.** This is deliberately small. If the kit does not run on four signers in CI by week 4, Galaxy stops here having spent USD 6,600. Today one runs in CI (the bdk-dev store, with and without the guard); hashsig and the MCP wallet run outside it.

### Milestone 2: the defence as a library. Weeks 5 to 12. 200 hours. USD 12,000 plus USD 1,500 equipment.

- `StateStore` implementations for BDK: the self-identifying file, and the two-site rule with real second sites: a TPM 2.0 counter (software TPM in CI and one physical board), a PKCS#11 HSM object, and a small authenticated remote witness. The designs are taken from the rollback-protection literature [10] [11] [12], not invented here.
- Rollback below the filesystem, which the prototype cannot see: schedules that snapshot and roll back a whole virtual machine (QEMU/KVM) and a block device, and an evaluation of the hypervisor's VM generation ID as a third signal.
- Pull request with the stores and tests to shrincsnet/bdk-dev, and to the first wallet library that signs Hashstone spends if that is a different one.

Acceptance: every restore and clone schedule, at file level and at machine level, gives 0 reused keys with a second site outside the snapshot, and the negative controls still fail as they should.

### Milestone 3: custody flows and the chain watcher. Weeks 13 to 20. 200 hours. USD 12,000 plus USD 900 equipment.

- Schedules for how custodians actually operate: active and standby signers, a recovery drill, moving a key between machines, several signers sharing one key, replacing a stuck transaction (RBF) after a restart.
- Chain watcher: a public page listing every reused one-time key on SHRINCSnet with its forgery cost, run from our own node so that it is a census and not a sample, and a check wallets can run before signing that compares the counter with the positions already visible in their own transactions. The idea is in RFC 10033 section 4 [4] and in shrincs.review FND-020904, and the MCP wallet's pull request 19 is a first implementation; the 26 December run shows what such a check needs to be safe (one send at a time, mempool included).
- An operator runbook: what to do with a SHRINCS key after a restore, a failover or a suspected copy.

### Milestone 4: profile 1.0 and handover. Weeks 21 to 26. 140 hours. USD 8,400 plus USD 600 equipment.

- State-safety profile 1.0 and results for every signer that exists by then.
- All fixes upstream; proposed additions to the BIP 363 state guide (executable test cases for the rules it states in prose), and a paragraph offered to the Hashstone and Waystone drafts that points from "signers that cannot guarantee their state" to a test.
- Write-up for the bitcoin-dev list and Delving Bitcoin; maintenance notes so the kit can be run by anyone.

Total: 640 hours, USD 38,400, plus USD 3,600 equipment and test infrastructure (TPM boards, one HSM, hardware wallets, cloud machines for snapshot tests). **USD 42,000.**

## Who else works on this (checked 14 December 2026, Project Eleven row added 19 December, re-checked 26 December)

| Who | What they cover | What they leave open |
|---|---|---|
| SHRINCS BIP authors (BIP 363, bitcoin/bips#2407) | The scheme, a prose state guide | No test for any state rule; the guide leaves state storage to the caller ("offloaded to the caller"). Unchanged in kind on 26 Dec |
| Waystone authors (Delving Bitcoin 3789, 17 Dec) and Hashstone (hashstone.org, bip-tapscript-c2, node pull request 7, rbitcoin, Libbitcoin pull request 2242) | Consensus rules, verification, test vectors, a test network | Signer state gets one sentence in Waystone's post and a three-sentence bullet in Hashstone's draft. No wallet signs Hashstone spends yet (SHRINCSnet notes, 26 Dec) |
| shrincs.review (AI review swarm; about 1,700 findings when first read on 14 Dec, 4,804 accepted on 27 Dec) | Reading of the spec and of independent implementations, some models, one census of the first test chain | In the findings we checked no upstream signer was built or run (one ran a Python model of hashsig's reload path); nothing is filed with maintainers; no defence |
| Signer authors (bdk-dev, hashsig, browser wallet, rue-shrincs, hashsigs-rs) | Crash and race safety of their own store, to varying degrees | Restore, clone and rollback: "never do this" in the docs |
| SHRINCSnet | A test network and explorer, restarted on 23 Dec under Hashstone | No standing watcher for reused keys. For the first chain, an accepted finding (FND-020904) is a one-time census of blocks 0 to 3095 that lists four reused keys with transactions and cost; our sampled scan found two of them and one more after block 3095. An outside contributor's counter guard for the MCP wallet is open (pull request 19); we ran it, found the same-moment gap, and its author adopted our lock |
| Ethereum (EIP-8310 stateful keystore, leanXMSS work) | The same problem for validators | Validator keys, not Bitcoin wallets; nothing there tests a SHRINCS signer |
| NIST SP 800-208 | Stateful hash signatures in hardware modules | Forbids key export; does not fit seed-backed wallets |
| Project Eleven (review of SHRINCS, WOTS+C article, CUTS) [7] [8] [9] | Names the custody risk in prose, estimates the reuse cost by simulation, designs a scheme that tolerates reuse | As far as we could read: no signer run, nothing forged, no test or defence for SHRINCS signers; argues against the stateful path as the standard one |

## Four objections, answered

**"Could a custodian do this in-house, or just ask an AI?"** An AI swarm has already read this code and logged several thousand findings. That is our evidence of need, and we credit what it found. In the findings we read it did not build or run a single signer, and the restore case is not a code bug that a reader flags: the code is correct and the documentation is honest. It takes an executed restore, two real signatures and a forged third to show what the sentence "never restore" is worth, and a tested store to replace it. A custodian testing only its own signer gets no shared oracle, no comparison and no upstream fix.

**"Does the ecosystem already cover it?"** The two tables above are the documented check. The problem has been described since 2016 [1] and ETSI's report states that it offers no mitigation for back-up and restore [2]. The rules that exist (RFC 10033 section 4, and the state guide's "keep the counter at several sites") are prose. On 14 December we searched the five signers for any persistent restore detection and found none, and on 19 and 26 December we found no published test kit that runs SHRINCS signers. The nearest things are a forgery on a Python model of one signer's reload path (FND-005144) and a one-time census of reused keys on the first test chain (FND-020904); both are credited above.

**"Why not pick a scheme where reuse does no harm?"** That is Project Eleven's position, and CUTS shows it can be done at 1,424 bytes a signature, against 548 for the smallest SHRINCS signature [8]. It is a decision for Bitcoin's developers, not for this grant. Both proposals on the table use SHRINCS, wallets for it are about to be written, and on its first test network a key was reused by accident within four days. The kit's schedules and adapters do not depend on the scheme, so they carry over whichever way that decision goes.

**"Bitcoin has not chosen between Waystone and Hashstone, and may choose neither. Why fund this now?"** Because the part this project tests is the part the two share. The kit works at the signer's state store, below the transaction format. That was tested by events: when SHRINCSnet restarted under different rules on 23 December, the signer tests needed no change, and the chain reader was ported in a day (about 210 lines, in this repository, checked in CI). If Bitcoin in the end allows only stateless signatures, the kit's numbers are part of the evidence for that decision, and the same schedules apply to any stateful scheme that replaces SHRINCS.

## Risks, designed to fail cheaply

- **The rules change again, or SHRINCS is replaced.** hashstone.org says its code and documents are in flux, and SHRINCSnet's notes say to expect changes. The kit's adapters and schedules are scheme-independent; only the oracle (about 300 lines) knows SHRINCS and only the chain reader knows the transaction format. The 23 December restart cost one day. The same problem exists for any stateful scheme, including Ethereum's.
- **Maintainers do not answer, or do not want the defence.** No repository maintainer has answered so far; one pull request author has (see the table above). Then it ships as a separate crate that implements their interface, and the kit and profile still stand. Milestone 2 names the pull request, not its merge, as the deliverable.
- **Machine-level rollback cannot be detected reliably.** Then the result is a measured table of what each signal catches, and the runbook says "second site or stateless". That is still more than any signer we read documents today.
- **One person.** Milestone 1 is small on purpose, and everything is public from the first week.

## What this ask does not include

- No change to consensus rules, to P2MR or to the SHRINCS scheme.
- No audit of the cryptography. The oracle uses the BIP's reference verifier as its judge.
- No production custody integration and no handling of anyone's funds. All keys are test keys.
- No forged signatures for keys we do not own. On the public test network the watcher reports cost only.

## Applicant

Ashwin Goyal builds test harnesses that find defects in other people's implementations and lands the fixes:

- [bitcoin/bips #2273](https://github.com/bitcoin/bips/pull/2273): the BIP 360 reference implementation could emit control blocks deeper than consensus allows, and its validation checks vanished under `python -O`. Found by differential testing against an independent implementation, ACKed by BIP 360 co-author Hunter Beast (cryptoquick) and by Jon Atack, merged by Jon Atack on 21 September 2026. BIP 360 (P2MR) is the output type both current proposals build on.
- FilOz merged four fixes after report pdp#314 on Filecoin's proof-of-data-possession contracts.
- tetherto/wdk-wallet-btc #141, ethereum/clear-signing-erc7730-registry #3141, KyberSwap #1879, x402 #3674: merged fixes, October and November 2026.
- block/goose #14059: a security fix (Unicode tags in MCP tool definitions are now sanitised at discovery), merged 11 December 2026.

Portfolio: https://ashwin-goyal-portfolio.vercel.app/

## Other funding and earlier contact

- An earlier application to this initiative ("P2MR Assurance Lab", August 2026, USD 400,000) is superseded by this one. That proposal asked Galaxy to fund a budget. This one asks for a fraction of it, for work that already runs.
- No other funding has been received or applied for on this work.

## References

1. D. McGrew, P. Kampanakis, S. Fluhrer, S.-L. Gazdag, D. Butin, J. Buchmann, "State Management for Hash-Based Signatures", SSR 2016. https://eprint.iacr.org/2016/357
2. ETSI TR 103 692 V1.1.1, "CYBER; State management for stateful authentication mechanisms", November 2021. https://www.etsi.org/deliver/etsi_tr/103600_103699/103692/01.01.01_60/tr_103692v010101p.pdf
3. NIST SP 800-208, "Recommendation for Stateful Hash-Based Signature Schemes", October 2020. https://doi.org/10.6028/NIST.SP.800-208
4. T. Wiggers, K. Bashiri, S. Kölbl, J. Goodman, S. Kousidis, "Hash-Based Signatures: State and Backup Management", RFC 10033, September 2026. https://www.rfc-editor.org/rfc/rfc10033
5. L. Groot Bruinderink, A. Hülsing, "'Oops, I did it again': Security of One-Time Signatures under Two-Message Attacks", SAC 2017. https://eprint.iacr.org/2016/1042
6. S. Fluhrer, "Oops, I did it again revisited: another look at reusing one-time signatures", 2023. https://eprint.iacr.org/2023/1905
7. C. Deegan, A. Pruden, "A review of SHRINCS", Project Eleven Research, 28 August 2026. https://research.projecteleven.com/articles/a-review-of-shrincs
8. J. Judd, L. Tajan, C. Deegan, F. Akal, "CUTS: Chained Uniform-sum Tree Signatures", October 2026 (abstract read; figures for 1,424 bytes are from it). https://eprint.iacr.org/2026/2455
9. L. Tajan, "WOTS+ vs WOTS+C: do we still need the Winternitz checksum?", Project Eleven Research, 4 December 2026. https://research.projecteleven.com/articles/wots-plus-c-winternitz-checksum
10. B. Parno, J. Lorch, J. Douceur, J. Mickens, J. McCune, "Memoir: Practical State Continuity for Protected Modules", IEEE S&P 2011. https://www.andrew.cmu.edu/user/bparno/papers/memoir.pdf
11. R. Strackx, F. Piessens, "Ariadne: A Minimal Approach to State Continuity", USENIX Security 2016. https://www.usenix.org/conference/usenixsecurity16/technical-sessions/presentation/strackx
12. S. Matetic, M. Ahmed, K. Kostiainen, A. Dhar, D. Sommer, A. Gervais, A. Juels, S. Capkun, "ROTE: Rollback Protection for Trusted Execution", USENIX Security 2017. https://www.usenix.org/conference/usenixsecurity17/technical-sessions/presentation/matetic
13. T. Ristenpart, S. Yilek, "When Good Randomness Goes Bad: Virtual Machine Reset Vulnerabilities and Hedging Deployed Cryptography", NDSS 2010. https://rist.tech.cornell.edu/papers/sslhedge.html
14. T. S. Pillai, V. Chidambaram, R. Alagappan, S. Al-Kiswany, A. C. Arpaci-Dusseau, R. H. Arpaci-Dusseau, "All File Systems Are Not Created Equal: On the Complexity of Crafting Crash-Consistent Applications", OSDI 2014. https://www.usenix.org/conference/osdi14/technical-sessions/presentation/pillai
15. A. Rebello, Y. Patel, R. Alagappan, A. C. Arpaci-Dusseau, R. H. Arpaci-Dusseau, "Can Applications Recover from fsync Failures?", USENIX ATC 2020. https://www.usenix.org/conference/atc20/presentation/rebello
16. The Block, "Seventy-five Eth2 validators got slashed this week due to a bug witnessed by Staked", 4 February 2021. https://www.theblock.co/news/ecosystems/2021-02-04-eth2-validators-slashed-staked-bug-93730
17. Lido, "Post Mortem: Lido on Ethereum RockLogic GmbH Slashing Incident", 2023. https://blog.lido.fi/loe-rocklogic-gmbh-slashing-incident
18. Lido, "Post Mortem: Lido on Ethereum Launchnodes Slashing Incident", 2023. https://blog.lido.fi/post-mortem-launchnodes-slashing-incident/
