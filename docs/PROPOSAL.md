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
| 14 Dec 2026 | Exact forgery cost once a one-time key signs twice: median 2^38 hash evaluations, range 2^27 to 2^51 over 200 message pairs; three signatures 2^24 to 2^28. One signature: 2^128. | `oracle/cost.py` |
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

## What Galaxy's funding delivers

Hours are the applicant's own. Rate USD 60 per hour. Each milestone ends with public artifacts that can be checked without trusting a report.

### Milestone 1: the kit, public and running. Weeks 1 to 4. 100 hours. USD 6,000 plus USD 600 equipment.

- state-gauntlet v0.1 with CI: adapters for bdk-dev, hashsig (Go and C++), the SHRINCSnet browser wallet and one more signer (candidates: ledger_shrincs in the Ledger emulator, rue-shrincs).
- Six schedules per signer: race, kill, power loss (writes that were never synced are dropped), restore, clone, stuck lock.
- State-safety profile v0: each rule of `docs/state.md` mapped to a test, and a public table of which signer passes which.
- hashsig fix merged or answered by its maintainer.

**Checkpoint.** This is deliberately small. If the kit does not run on four signers by week 4, Galaxy stops here having spent USD 6,600.

### Milestone 2: the defence as a library. Weeks 5 to 12. 200 hours. USD 12,000 plus USD 1,500 equipment.

- `StateStore` implementations for BDK: the self-identifying file, and the two-site rule with real second sites: a TPM 2.0 counter (software TPM in CI and one physical board), a PKCS#11 HSM object, and a small authenticated remote witness.
- Rollback below the filesystem, which the prototype cannot see: schedules that snapshot and roll back a whole virtual machine (QEMU/KVM) and a block device, and an evaluation of the hypervisor's VM generation ID as a third signal.
- Pull request to shrincsnet/bdk-dev with the stores and tests.

Acceptance: every restore and clone schedule, at file level and at machine level, gives 0 reused keys with a second site outside the snapshot, and the negative controls still fail as they should.

### Milestone 3: custody flows and the chain watcher. Weeks 13 to 20. 200 hours. USD 12,000 plus USD 900 equipment.

- Schedules for how custodians actually operate: active and standby signers, a recovery drill, moving a key between machines, several signers sharing one key, replacing a stuck transaction (RBF) after a restart.
- Chain watcher: a public page listing every reused one-time key on SHRINCSnet with its forgery cost, and a check wallets can run before signing that compares the counter with the positions already visible in their own transactions (the idea is from shrincs.review FND-020904; we build and test it).
- An operator runbook: what to do with a SHRINCS key after a restore, a failover or a suspected copy.

### Milestone 4: profile 1.0 and handover. Weeks 21 to 26. 140 hours. USD 8,400 plus USD 600 equipment.

- State-safety profile 1.0 and results for every signer that exists by then.
- All fixes upstream; proposed additions to `docs/state.md` (executable test cases for the rules it states in prose).
- Write-up for the bitcoin-dev list and Delving Bitcoin; maintenance notes so the kit can be run by anyone.

Total: 640 hours, USD 38,400, plus USD 3,600 equipment and test infrastructure (TPM boards, one HSM, hardware wallets, cloud machines for snapshot tests). **USD 42,000.**

## Who else works on this (checked 14 December 2026)

| Who | What they cover | What they leave open |
|---|---|---|
| SHRINCS BIP authors (bitcoin/bips#2407) | The scheme, a prose state guide | No test for any state rule; guide says so itself ("offloaded to the caller") |
| shrincs.review (AI review swarm, about 1,700 findings) | Reading of the spec and of independent implementations | Works by reading: the findings we checked say no upstream code was compiled or executed; nothing is filed with maintainers; no defence |
| Signer authors (bdk-dev, hashsig, browser wallet, rue-shrincs, hashsigs-rs) | Crash and race safety of their own store, to varying degrees | Restore, clone and rollback: "never do this" in the docs |
| SHRINCSnet | A live test network and explorer | No watcher for reused keys. One unreviewed public claim (FND-020904) says four keys were reused and lists none; our scan lists three with transactions and cost |
| Ethereum (EIP-8310 stateful keystore, leanXMSS work) | The same problem for validators | TheDAO Security Fund's request for proposals on post-quantum wallet security is open and 4.2% funded |
| NIST SP 800-208 | Stateful hash signatures in hardware modules | Forbids key export; does not fit seed-backed wallets |

## Two objections, answered

**"Could a custodian do this in-house, or just ask an AI?"** An AI swarm has already read this code and logged about 1,700 findings. That is our evidence of need, and we credit what it found. It did not run a single signer, and the restore case is not a code bug that a reader flags: the code is correct and the documentation is honest. It takes an executed restore, two real signatures and a forged third to show what the sentence "never restore" is worth, and a tested store to replace it. A custodian testing only its own signer gets no shared oracle, no comparison and no upstream fix.

**"Does the ecosystem already cover it?"** The table above is the documented check. The one existing rule (keep the counter at several sites) exists as prose in a draft. On 14 December we searched the five signers for any persistent restore detection and found none.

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
- tetherto/wdk-wallet-btc #141, Sourcify #3141, KyberSwap #1879, x402 #3674: merged fixes, October and November 2026.

Portfolio: https://ashwin-goyal-portfolio.vercel.app/

## Other funding and earlier contact

- An earlier application to this initiative ("P2MR Assurance Lab", August 2026, USD 400,000) is superseded by this one. That proposal asked Galaxy to fund a budget. This one asks for a fraction of it, for work that already runs.
- No other funding has been received or applied for on this work.
- Prior small grants on unrelated work: 0G Buildathon, Genkai.
