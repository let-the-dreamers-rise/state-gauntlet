# state-gauntlet: keeping SHRINCS signing state safe through backups, failover and restores

Application to the Galaxy Bitcoin Quantum Readiness Initiative. Category: wallet or custodian tooling.
Applicant: Ashwin Goyal (GitHub `let-the-dreamers-rise`), individual, India. Ask: USD 42,000 over 26 weeks, paid by milestone. All work open source (MIT).
Every number below was measured on the dates given. Raw results and the code that produced them are in this repository.

## The short version

SHRINCS is the hash-based signature in the post-quantum design now on the table for Bitcoin ("Design for a Bitcoin cryptography upgrade", Delving Bitcoin, 7 December 2026; specification in bitcoin/bips#2407; live on the SHRINCSnet test network since 10 December). Its compact signatures are safe only while a signer never uses the same one-time key twice. Which key comes next is a counter on disk. A custodian restores disks, fails over to standbys and runs recovery drills as routine.

On 14 December 2026 we took the wallet store of the SHRINCSnet BDK fork, signed five times, restored a backup taken four signatures earlier, and signed four more times. Four one-time keys were now used twice. From two public signatures on one of them we computed a signature on a message the wallet never saw, in 376 seconds on four CPU cores. The BIP reference verifier and the BDK verifier both accept it.

It also already happens without any attacker. The same day we read the four-day-old SHRINCSnet test chain (blocks 0 to 3476) with the wallet's own verifier. Among 1,693 verified compact signatures from 359 keys, three keys have a one-time key that signed two different transactions. The counted forgery cost is 2^37 to 2^41 hash evaluations, about 35 minutes to 10 hours on the same four cores. We did not forge for them: those keys belong to other people. The count is a lower bound, because stress-test blocks were only sampled.

Nobody did anything wrong in that wallet's code. Its documentation says "never restore, never copy". That sentence is the entire defence today, in every signer we read, and it is the one rule a custody operation cannot follow.

This grant pays for three things: a test kit that makes any signer prove what happens to its state under restore, clone, failover, crash and power loss; a tested defence that wallets and custodians can adopt; and the fixes sent upstream.

## What already exists (unpaid, done before applying)

| Date | Result | Where |
|---|---|---|
| 14 Dec 2026 | Exact forgery cost once a one-time key signs twice: median 2^38 hash evaluations, range 2^27 to 2^51 over 200 message pairs; three signatures 2^24 to 2^28. One signature: 2^128. This agrees with the one published estimate for these parameters (Project Eleven, 4 Dec 2026: about 34 bits averaged over 1,000 simulated pairs [9]): averaged the same way our exact count gives 2^33.5, and the typical pair costs 2^38.4. | `oracle/cost.py`, `oracle/compare_published.py` |
| 14 Dec 2026 | Forged signatures from two and from three signatures, accepted by the BIP reference verifier (shrincs-bip aba7b30) and by the BDK fork's Rust verifier (bdk-dev 6c7e049). 70 million hashes per second on 4 cores, no GPU. | `oracle/`, `results/` |
| 14 Dec 2026 | andrepatta/hashsig (C++ and Go, 9b5aed3): the README's own example reuses 22 one-time keys in 200 rounds when four processes sign at once; forged signature in 34 s. Fix written in both languages with tests that fail before and pass after; sent as [andrepatta/hashsig#3](https://github.com/andrepatta/hashsig/pull/3) on 19 Dec. | `upstream/hashsig/` |
| 14 Dec 2026 | Restore and clone on two signers (bdk-dev wallet store, hashsig): 4 keys reused in every run; forged from exactly two signatures in 4 s to 376 s. Kill at a random moment: safe on both. | `schedules/`, `results/` |
| 14 Dec 2026 | Defence prototype against the BDK fork's own `StateStore` interface, about 300 lines: restore, clone, race and kill all give 0 reuse. A negative control shows where it stops working. | `adapters/bdk-guard/` |
| 14 Dec 2026 | Read-only scan of SHRINCSnet, blocks 0 to 3476: 3 of 359 keys with compact signatures already have a reused one-time key (forgery cost 2^37 to 2^41). Lower bound. | `watch/`, `results/watch-shrincsnet-0-3476.json` |

Credit where it is due. The claim that hashsig reuses keys under concurrent signing was first made by the shrincs.review review swarm from reading the code (FND-014629, 13 Dec), and the swarm also noted that hashsig has no rollback check (FND-005144). Neither was executed, measured or filed with the maintainer. A macOS `fsync` gap we found independently was already hashsig issue #1, so we do not claim it. One behaviour we first took for a BDK bug (a kill can leave the key locked) is documented by its authors as deliberate, so we report it only as a measurement.

## Why this is the custody problem

The SHRINCS state guide in the BIP pull request (bitcoin/bips#2407, `docs/state.md`) is clear: state "must not" live only on a standard filesystem, and a careful signer keeps the counter at several sites and never signs below the highest one. As of 14 December 2026 none of the five signers we read (bdk-dev, hashsig, the SHRINCSnet browser wallet, rue-shrincs, hashsigs-rs) implements that rule, and we found no test that checks it. Each stores one counter in one file or one browser database and tells the user not to restore it.

For a person with a hardware wallet that may be good enough. For an institution it is not:

- Backups, VM snapshots and disk images exist precisely so that state can be put back.
- A hot standby that takes over holds a copy of the counter that is a few signatures old.
- A recovery drill restores production state on purpose.
- The compact signatures (from 548 bytes) are the ones a custodian wants; the safe fallback is 5,777 bytes per signature forever after.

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
| Project Eleven, 2026 [7] [8] [9] | A review of SHRINCS (28 Aug) says the stateful design moves risk to wallets and custodians and names the same cases we test: rollback of a hardware wallet, restore of a cloud backup, failover between HSMs. It argues that stateful signing should not be the standard path for wallets. A second article (4 Dec) estimates about 34 bits after reuse. CUTS (Oct) is a different scheme built to survive a second signature: at 1,424 bytes it keeps 128 bits. | In the two articles no signer is run and no forgery is produced, and none of the three offers a test or a defence for SHRINCS signers. Their diagnosis is ours. If Bitcoin adopts SHRINCS as the 7 December design proposes, this grant is the work that diagnosis asks for. |
| Parno et al. (Memoir), 2011 [10]; Strackx and Piessens (Ariadne), 2016 [11]; Matetic et al. (ROTE), 2017 [12] | A machine cannot protect its own storage against rollback without a trusted counter or the help of other machines. ROTE does it with a group of machines that vouch for each other's counters instead of a hardware counter. | Built for SGX enclaves, not present in any wallet we read. Milestone 2 applies these designs to the wallet's state store instead of inventing one. |
| Ristenpart and Yilek, 2010 [13] | Replaying a virtual machine snapshot exposed a TLS server's DSA signing key. Snapshot rollback breaking signature keys in deployed software has been a measured fact for sixteen years. | Motivates the machine-level schedules in Milestone 2. |
| Pillai et al., 2014 [14]; Rebello et al., 2020 [15] | 60 crash vulnerabilities in 11 widely used applications; none of five major applications handled a failed `fsync` adequately on three Linux file systems. | Careful authors get durability wrong. The power-loss schedule in Milestone 1 follows their method: replay the writes and drop what was never synced. |

One more kind of evidence comes from production. Ethereum validators have had the same obligation since 2020: never sign two conflicting messages, enforced by a local slashing-protection database. Professional operators broke it through exactly the operations listed above. Staked lost 75 validators in February 2021 after turning off persistence of that database [16]. RockLogic lost 11 in April 2023 when keys were live in two clusters after a failover [17]. Launchnodes lost 20 in October 2023 when a fallback was started while the original was still running [18]. There the price was up to about one ETH per validator, and Ethereum answered with a standard format for moving that database between machines (EIP-3076). With SHRINCS the price is a key anyone can forge for, and no such format exists yet.

## What Galaxy's funding delivers

Hours are the applicant's own. Rate USD 60 per hour. Each milestone ends with public artifacts that can be checked without trusting a report.

### Milestone 1: the kit, public and running. Weeks 1 to 4. 100 hours. USD 6,000 plus USD 600 equipment.

- state-gauntlet v0.1 with CI: adapters for bdk-dev, hashsig (Go and C++), the SHRINCSnet browser wallet and one more signer (candidates: ledger_shrincs in the Ledger emulator, rue-shrincs).
- Six schedules per signer: race, kill, power loss (writes that were never synced are dropped, the method of [14]), restore, clone, stuck lock.
- State-safety profile v0: each rule of `docs/state.md` and each requirement of RFC 10033 section 4 [4] mapped to a test, and a public table of which signer passes which.
- hashsig fix merged or answered by its maintainer.

**Checkpoint.** This is deliberately small. If the kit does not run on four signers by week 4, Galaxy stops here having spent USD 6,600.

### Milestone 2: the defence as a library. Weeks 5 to 12. 200 hours. USD 12,000 plus USD 1,500 equipment.

- `StateStore` implementations for BDK: the self-identifying file, and the two-site rule with real second sites: a TPM 2.0 counter (software TPM in CI and one physical board), a PKCS#11 HSM object, and a small authenticated remote witness. The designs are taken from the rollback-protection literature [10] [11] [12], not invented here.
- Rollback below the filesystem, which the prototype cannot see: schedules that snapshot and roll back a whole virtual machine (QEMU/KVM) and a block device, and an evaluation of the hypervisor's VM generation ID as a third signal.
- Pull request to shrincsnet/bdk-dev with the stores and tests.

Acceptance: every restore and clone schedule, at file level and at machine level, gives 0 reused keys with a second site outside the snapshot, and the negative controls still fail as they should.

### Milestone 3: custody flows and the chain watcher. Weeks 13 to 20. 200 hours. USD 12,000 plus USD 900 equipment.

- Schedules for how custodians actually operate: active and standby signers, a recovery drill, moving a key between machines, several signers sharing one key, replacing a stuck transaction (RBF) after a restart.
- Chain watcher: a public page listing every reused one-time key on SHRINCSnet with its forgery cost, and a check wallets can run before signing that compares the counter with the positions already visible in their own transactions (the idea is in RFC 10033 section 4 [4] and in shrincs.review FND-020904; we build and test it).
- An operator runbook: what to do with a SHRINCS key after a restore, a failover or a suspected copy.

### Milestone 4: profile 1.0 and handover. Weeks 21 to 26. 140 hours. USD 8,400 plus USD 600 equipment.

- State-safety profile 1.0 and results for every signer that exists by then.
- All fixes upstream; proposed additions to `docs/state.md` (executable test cases for the rules it states in prose).
- Write-up for the bitcoin-dev list and Delving Bitcoin; maintenance notes so the kit can be run by anyone.

Total: 640 hours, USD 38,400, plus USD 3,600 equipment and test infrastructure (TPM boards, one HSM, hardware wallets, cloud machines for snapshot tests). **USD 42,000.**

## Who else works on this (checked 14 December 2026, Project Eleven row added 19 December)

| Who | What they cover | What they leave open |
|---|---|---|
| SHRINCS BIP authors (bitcoin/bips#2407) | The scheme, a prose state guide | No test for any state rule; guide says so itself ("offloaded to the caller") |
| shrincs.review (AI review swarm, about 1,700 findings) | Reading of the spec and of independent implementations | Works by reading: the findings we checked say no upstream code was compiled or executed; nothing is filed with maintainers; no defence |
| Signer authors (bdk-dev, hashsig, browser wallet, rue-shrincs, hashsigs-rs) | Crash and race safety of their own store, to varying degrees | Restore, clone and rollback: "never do this" in the docs |
| SHRINCSnet | A live test network and explorer | No watcher for reused keys. One unreviewed public claim (FND-020904) says four keys were reused and lists none; our scan lists three with transactions and cost |
| Ethereum (EIP-8310 stateful keystore, leanXMSS work) | The same problem for validators | TheDAO Security Fund's request for proposals on post-quantum wallet security is open and 4.2% funded |
| NIST SP 800-208 | Stateful hash signatures in hardware modules | Forbids key export; does not fit seed-backed wallets |
| Project Eleven (review of SHRINCS, WOTS+C article, CUTS) [7] [8] [9] | Names the custody risk in prose, estimates the reuse cost by simulation, designs a scheme that tolerates reuse | As far as we could read: no signer run, nothing forged, no test or defence for SHRINCS signers; argues against the stateful path as the standard one |

## Two objections, answered

**"Could a custodian do this in-house, or just ask an AI?"** An AI swarm has already read this code and logged about 1,700 findings. That is our evidence of need, and we credit what it found. It did not run a single signer, and the restore case is not a code bug that a reader flags: the code is correct and the documentation is honest. It takes an executed restore, two real signatures and a forged third to show what the sentence "never restore" is worth, and a tested store to replace it. A custodian testing only its own signer gets no shared oracle, no comparison and no upstream fix.

**"Does the ecosystem already cover it?"** The two tables above are the documented check. The problem has been described since 2016 [1] and ETSI's report states that it offers no mitigation for back-up and restore [2]. The one existing rule (keep the counter at several sites) exists as prose in a draft. On 14 December we searched the five signers for any persistent restore detection and found none, and on 19 December we found no published test kit or executed forgery for SHRINCS signers.

**"Why not pick a scheme where reuse does no harm?"** That is Project Eleven's position, and CUTS shows it can be done at 1,424 bytes a signature, against 548 for the smallest SHRINCS signature [8]. It is a decision for Bitcoin's developers, not for this grant. The design on the table is SHRINCS, wallets for it are being written now, and three keys on its test network already have a reused one-time key. The kit's schedules and adapters do not depend on the scheme, so they carry over whichever way that decision goes.

## Risks, designed to fail cheaply

- **SHRINCS changes or is replaced.** The design is new and still moving. The kit's adapters and schedules are scheme-independent; only the oracle (about 300 lines) knows SHRINCS. The same problem exists for any stateful scheme, including Ethereum's.
- **Maintainers do not want the defence.** Then it ships as a separate crate that implements their interface, and the kit and profile still stand. Milestone 2 names the pull request, not its merge, as the deliverable.
- **Machine-level rollback cannot be detected reliably.** Then the result is a measured table of what each signal catches, and the runbook says "second site or stateless". That is still more than exists.
- **One person.** Milestone 1 is small on purpose, and everything is public from the first week.

## What this ask does not include

- No change to consensus rules, to P2MR or to the SHRINCS scheme.
- No audit of the cryptography. The oracle uses the BIP's reference verifier as its judge.
- No production custody integration and no handling of anyone's funds. All keys are test keys.
- No forged signatures for keys we do not own. On the public test network the watcher reports cost only.

## Applicant

Ashwin Goyal builds test harnesses that find defects in other people's implementations and lands the fixes:

- bitcoin/bips #2273: corrections to the BIP-360 reference material, merged September 2026 with ACKs from the BIP's author and Jon Atack.
- FilOz merged four fixes after report pdp#314 on Filecoin's proof-of-data-possession contracts.
- tetherto/wdk-wallet-btc #141, ethereum/clear-signing-erc7730-registry #3141, KyberSwap #1879, x402 #3674: merged fixes, October and November 2026.
- block/goose #14059: a security fix (Unicode tags in MCP tool definitions are now sanitised at discovery), merged 11 December 2026.

Portfolio: https://ashwin-goyal-portfolio.vercel.app/

## Other funding and earlier contact

- An earlier application to this initiative ("P2MR Assurance Lab", August 2026, USD 400,000) is superseded by this one. That proposal asked Galaxy to fund a budget. This one asks for a fraction of it, for work that already runs.
- No other funding has been received or applied for on this work.
- Prior small grants on unrelated work: 0G Buildathon, Genkai.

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
