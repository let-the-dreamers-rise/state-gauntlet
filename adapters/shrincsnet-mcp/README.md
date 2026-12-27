# shrincsnet-mcp: the SHRINCSnet MCP wallet under the gauntlet

The [SHRINCSnet MCP server](https://github.com/shrincsnet/web) (`mcp/server.mjs`) lets an agent create a P2MR
wallet and send from it. It keeps no state: the caller passes the wallet secrets and, for a compact signature, the
SHRINCS counter to sign with (`shrincs_counter`). A counter passed twice signs twice with one one-time key.

This adapter runs the real server and its real WebAssembly wallet core end to end, by calling its tools as an agent
does. The two backends the server talks to (explorer REST API and node RPC) are replaced by `stub.mjs`, which holds a
small chain in memory. Every key is created by the test. Nothing is sent to SHRINCSnet or any other network.

## What it runs

`run.mjs` does, in order:

1. the same counter again while the first spend is unconfirmed and the explorer has not indexed it yet (only the
   node's mempool knows it);
2. the same counter again after confirmation;
3. a counter below the highest one used, after a send with several inputs;
4. the same counter twice with `broadcast: false` (no chain check can see the first signature);
5. a hybrid wallet (P-521 and SHRINCS in one signature);
6. the last counter of the tree, then any counter;
7. stateless and ECC sends, which must keep working;
8. the same counter from 2 and from 4 callers **at the same moment**, 20 rounds each, with and without explorer lag.
   The stub rejects a transaction that spends an already spent coin, as a node does, so a round counts only
   transactions a node would accept.

Every accepted transaction is then read by `watch/chainwatch` (bdk-dev's `verify_p2mr_input`) and `watch/reuse.py`,
which count the keys whose one-time key signed two different messages and the exact forgery cost.

## Results, 26 December 2026

Sent upstream the same day as a [review comment on pull request 19](https://github.com/shrincsnet/web/pull/19#issuecomment-8106289454). The pull request's author [reproduced it with his own harness](https://github.com/shrincsnet/web/pull/19#issuecomment-8106693262) and took the lock into the pull request as commit 30c4b6e.

Files in `results/shrincsnet-mcp/`. "Signed again" means the server returned a second accepted transaction with a
counter that had already signed.

| Build | Same counter again, in sequence (steps 1, 2, 3, 5, 6) | Same counter at the same moment |
|---|---|---|
| `main` 198d9a0 | signed again every time | reused in 15 to 20 of 20 rounds |
| [shrincsnet/web#19](https://github.com/shrincsnet/web/pull/19), first commit 2420d67 | step 1 signed again, the rest refused | reused in 10 to 20 of 20 rounds |
| shrincsnet/web#19, head a543f58 | all refused | reused in 14 to 19 of 20 rounds |
| a543f58 with `upstream/shrincsnet-web/one-at-a-time.patch` | all refused | 0 of 80 rounds |

Reading the table:

- Pull request 19 (by the author of [issue 18](https://github.com/shrincsnet/web/issues/18), who reported the
  problem after hitting it) adds a guard: `wallet_send` refuses a counter at or below the highest one in the wallet's
  broadcast transactions. On its head commit the guard holds in every sequential step, including the mempool-only
  path its description lists as not tested.
- Its first commit fails step 1. That is the defect a reviewer found there by reading the code; this run reaches the
  same conclusion by execution.
- The guard reads the wallet's history, then signs, then broadcasts. Calls that overlap all read the same history.
  The wallet picks coins at random when no exact match exists (BDK's default, branch and bound with a single random
  draw as fallback), so overlapping calls usually spend different coins and a node accepts them all. On the head
  commit 68 of the 83 keys in the run end with a reused one-time key. Counted forgery cost: 2^30.6 to 2^49.5 hash
  evaluations where two transactions were accepted, 2^16.3 to 2^27.6 for three, 2^14.2 to 2^21.2 for four.
- The patch lets one `wallet_send` run at a time per wallet, in memory, for the length of the call. With it exactly
  one transaction per round is accepted and the others are refused by the guard.

Step 4 signs twice on every build, as each project documents: a signature that was never broadcast leaves no trace
on a chain. Nothing was forged in this adapter's runs; the cost is counted only.

## Limits

- The stub is not a node. It checks no signature and no consensus rule; the wallet core verifies each transaction it
  returns, and the reader verifies them again. Its only node-like rule is the double-spend rejection.
- The lock in the patch covers one server process. It cannot order sends made through another server or tool.
- 20 rounds per cell. The counts vary between runs because coin selection is random.

## Run it

Needs Node 22 or later, Rust with the `wasm32-unknown-unknown` target and `wasm-bindgen-cli` 0.2.130.

```sh
git clone https://github.com/shrincsnet/web && cd web && git checkout a543f58
(cd wallet/core && cargo build --release --target wasm32-unknown-unknown \
  && wasm-bindgen --target web --out-dir ../../mcp/pkg --out-name wallet_core \
     target/wasm32-unknown-unknown/release/shrincsnet_wallet_core.wasm)
(cd mcp && npm ci)
cd ../state-gauntlet
PAGED=1 node adapters/shrincsnet-mcp/run.mjs ../web/mcp pr19 out      # PAGED=0 for main, which pages differently
cargo run --release -p sg-chainwatch < out/pr19.txs > out/pr19.chainwatch
echo '{}' > out/pr19.scan.json
python3 -I watch/reuse.py <shrincs-bip checkout> out/pr19.txs out/pr19.chainwatch out/pr19.scan.json out/pr19.report.json
```

Not part of CI: it needs the wasm toolchain and a checkout of the server.
