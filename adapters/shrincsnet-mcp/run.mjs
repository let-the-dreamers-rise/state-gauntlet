// Drives the real SHRINCSnet MCP server (mcp/server.mjs, with its real WebAssembly wallet core)
// against the stand-in chain in stub.mjs, the way an agent would: by calling its tools.
//
// The scenario is the one that reuses a one-time key: a caller passes a `shrincs_counter` that
// the wallet has already signed with. Every key here is created by this test, nothing leaves
// this machine, and no public network is touched.
//
// usage: node run.mjs <path to a built mcp/ directory> <label> <out dir>
import { spawn } from 'node:child_process';
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { resolve } from 'node:path';
import { startStub } from './stub.mjs';

const [mcpDir, label, outDir] = [resolve(process.argv[2]), process.argv[3], resolve(process.argv[4])];
const STUB = 19000 + 10 * (Number(process.env.SLOT) || 0), MCP = STUB + 1;
const PAGED = process.env.PAGED === '1';   // the explorer pages 10 at a time (the backend the 1.2.x server expects)
mkdirSync(outDir, { recursive: true });

const wasm = await import(`${mcpDir}/pkg/wallet_core.js`);
wasm.initSync({ module: readFileSync(`${mcpDir}/pkg/wallet_core_bg.wasm`) });

await startStub(STUB, PAGED);
const server = spawn('node', ['server.mjs'], {
  cwd: mcpDir, stdio: ['ignore', 'pipe', 'inherit'],
  env: { ...process.env, PORT: String(MCP), API_URL: `http://127.0.0.1:${STUB}/api/v1`, RPC_URL: `http://127.0.0.1:${STUB}/rpc`, LLMS_FULL: `${mcpDir}/../site/llms-full.txt`, HTTPS_PROXY: '', HTTP_PROXY: '', https_proxy: '', http_proxy: '', NO_PROXY: '127.0.0.1' },
});
await new Promise((ok) => server.stdout.once('data', ok));

const ctl = (path, body) => fetch(`http://127.0.0.1:${STUB}/ctl/${path}`, { method: 'POST', body: typeof body === 'string' ? body : JSON.stringify(body ?? {}) }).then((r) => r.text());
async function call(name, args) {
  const r = await fetch(`http://127.0.0.1:${MCP}/mcp`, {
    method: 'POST', headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } }),
  });
  const j = await r.json();
  if (!j.result) throw new Error(JSON.stringify(j));
  const text = j.result.content[0].text;
  return j.result.isError ? { refused: text } : JSON.parse(text);
}

let fundings = 0;
async function newWallet(kind, coins) {
  const w = await call('wallet_create', { kind });
  const core = new wasm.WalletCore(w.secrets);
  const spk = core.scriptPubkeyHex(); core.free();
  // A made-up funding transaction: one input that spends nothing real, `coins` outputs of 100,000 sats.
  const out = 'a086010000000000' + (spk.length / 2).toString(16).padStart(2, '0') + spk;
  const hex = '02000000' + '01' + (++fundings).toString(16).padStart(2, '0').repeat(32) + '00000000' + '00' + 'ffffffff' + coins.toString(16).padStart(2, '0') + out.repeat(coins) + '00000000';
  await ctl('fund', { hex, address: w.address, scriptpubkey: spk });
  return w;
}

const log = [];
const step = (what, r) => {
  const short = r.refused ? { refused: r.refused } : { txid: r.txid, counters_used: r.shrincs_counters_used, next: r.next_shrincs_counter, sizes: r.signatures?.map((s) => s.size), status_next: r.min_next_shrincs_counter ?? (r.shrincs_counters_seen ? r.next_shrincs_counter : undefined), counters_seen: r.shrincs_counters_seen };
  log.push({ step: what, ...short });
  return r;
};
const send = (w, extra) => call('wallet_send', { secrets: w.secrets, to: w.address, amount_sats: 20000, ...extra });

// 1. A "pqc" wallet, the default kind.
const a = await newWallet('pqc', 4);
step('1 first send with shrincs_counter 0', await send(a, { shrincs_counter: 0 }));
await ctl('lag', 'on');   // the explorer has not indexed the mempool yet; the node has
step('2 counter 0 again, first send still unconfirmed and not yet indexed', await send(a, { shrincs_counter: 0, amount_sats: 15000 }));
await ctl('lag', 'off');
await ctl('mine');
step('3 counter 0 again, after confirmation', await send(a, { shrincs_counter: 0, amount_sats: 12000 }));
await ctl('mine');
const st = step('4 wallet_status', await call('wallet_status', { secrets: a.secrets }));
const next = st.min_next_shrincs_counter ?? (st.shrincs_counters_seen ? st.next_shrincs_counter : null) ?? 1;
const r5 = step(`5 send with the next counter (${next})`, await send(a, { shrincs_counter: next }));
await ctl('mine');
const all = step(`6 send_all with counter ${r5.next_shrincs_counter} (several inputs)`, await call('wallet_send', { secrets: a.secrets, to: a.address, send_all: true, shrincs_counter: r5.next_shrincs_counter }));
await ctl('mine');
step(`7 a counter inside the used range (${r5.next_shrincs_counter})`, await send(a, { shrincs_counter: r5.next_shrincs_counter, amount_sats: 11000 }));
const after = step('8 wallet_status', await call('wallet_status', { secrets: a.secrets }));
const free = all.next_shrincs_counter + 3;
step(`9 sign with counter ${free}, do not broadcast`, await send(a, { shrincs_counter: free, broadcast: false }));
step(`10 counter ${free} again, do not broadcast (the first was never sent, so no chain check can see it)`, await send(a, { shrincs_counter: free, amount_sats: 13000, broadcast: false }));
step('11 stateless send (no counter)', await send(a, {}));
step('12 ECC leaf send', await send(a, { leaf: 'ecc' }));

// 2. A hybrid wallet (P-521 + SHRINCS in one signature).
const h = await newWallet('hybrid', 2);
step('13 hybrid: first send with counter 0', await send(h, { shrincs_counter: 0 }));
await ctl('mine');
step('14 hybrid: counter 0 again', await send(h, { shrincs_counter: 0, amount_sats: 15000 }));

// 3. The last counter of the tree.
const e = await newWallet('pqc', 2);
step('15 last counter (64)', await send(e, { shrincs_counter: 64 }));
await ctl('mine');
step('16 any counter after the last one was used', await send(e, { shrincs_counter: 3, amount_sats: 15000 }));
step('17 stateless still works', await send(e, { amount_sats: 15000 }));

// 4. Calls at the same moment: `n` callers send from one wallet with the same counter, as a retry
// during a slow first call or two agents sharing a wallet would. Different amounts, so the
// transactions differ. A round counts as reused when two or more of them were accepted.
const ROUNDS = Number(process.env.ROUNDS ?? 20);
const race = {};
for (const lag of ['off', 'on']) for (const n of [2, 4]) {
  // lag on: the explorer has not indexed mempool transactions yet, only the node knows them.
  await ctl('lag', lag);
  let reusedRounds = 0, accepted = 0, refused = 0;
  for (let r = 0; r < ROUNDS; r++) {
    const w = await newWallet('pqc', 4);
    const results = await Promise.all(Array.from({ length: n }, (_, i) => send(w, { shrincs_counter: 0, amount_sats: 20000 + 1000 * i })));
    const ok = results.filter((x) => x.txid && x.shrincs_counters_used?.includes(0)).length;
    accepted += ok; refused += results.length - ok; reusedRounds += ok > 1;
    await ctl('mine');
  }
  race[`${n} callers, explorer lag ${lag}`] = { rounds: ROUNDS, rounds_with_counter_0_signed_twice_or_more: reusedRounds, accepted_transactions: accepted, refused_or_rejected: refused };
}
await ctl('lag', 'off');
log.push({ step: '18 same counter from callers at the same moment', ...race });

// Every broadcast transaction, in the line format the state-gauntlet chain reader takes.
const dump = JSON.parse(await ctl('dump'));
const lines = dump.filter((t) => t.prevouts.every(Boolean)).map((t) => `${t.txid} ${t.hex} ${t.prevouts.map((p) => `${p.scriptpubkey}:${p.value}`).join(',')} ${t.height ?? 0}`);
writeFileSync(`${outDir}/${label}.txs`, lines.join('\n') + '\n');
writeFileSync(`${outDir}/${label}.steps.json`, JSON.stringify(log, null, 1));
for (const l of log) console.log(JSON.stringify(l));
server.kill();
process.exit(0);
