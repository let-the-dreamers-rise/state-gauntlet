// A stand-in for the two backends the SHRINCSnet MCP server talks to: the explorer REST API
// (esplora/mempool style) and the node's JSON-RPC. It holds a tiny chain in memory so that the
// real mcp/server.mjs can be driven end to end without touching the public test network.
//
// Nothing here checks signatures or consensus rules. The wallet core does that itself before it
// returns a transaction (`verify_finalized_psbt_input`), and the test verifies the results again
// with an independent reader.
//
// usage: node stub.mjs <port>          (API at /api/v1, RPC at /rpc, test controls at /ctl)
import http from 'node:http';
import { createHash } from 'node:crypto';

const sha256d = (b) => createHash('sha256').update(createHash('sha256').update(b).digest()).digest();

// Minimal transaction parser (BIP 144 serialization).
export function parseTx(hex) {
  const b = Buffer.from(hex, 'hex');
  let o = 0;
  const u32 = () => { const v = b.readUInt32LE(o); o += 4; return v; };
  const u64 = () => { const v = b.readBigUInt64LE(o); o += 8; return Number(v); };
  const vi = () => { const f = b[o++]; if (f < 0xfd) return f; if (f === 0xfd) { const v = b.readUInt16LE(o); o += 2; return v; } if (f === 0xfe) return u32(); return u64(); };
  const bytes = (n) => { const v = b.subarray(o, o + n); o += n; return v; };
  const start = o; u32();
  const segwit = b[o] === 0 && b[o + 1] === 1;
  if (segwit) o += 2;
  const bodyStart = o;
  const vin = Array.from({ length: vi() }, () => ({ txid: Buffer.from(bytes(32)).reverse().toString('hex'), vout: u32(), scriptsig: bytes(vi()).toString('hex'), sequence: u32(), witness: [] }));
  const vout = Array.from({ length: vi() }, () => ({ value: u64(), scriptpubkey: bytes(vi()).toString('hex') }));
  const bodyEnd = o;
  if (segwit) for (const i of vin) i.witness = Array.from({ length: vi() }, () => bytes(vi()).toString('hex'));
  const locktime = b.subarray(o, o + 4);
  const stripped = Buffer.concat([b.subarray(start, start + 4), b.subarray(bodyStart, bodyEnd), locktime]);
  return { txid: Buffer.from(sha256d(stripped)).reverse().toString('hex'), vin, vout, size: b.length, weight: stripped.length * 3 + b.length };
}

export function startStub(port, PAGED = false) {
  const chain = { height: 10, txs: new Map(), order: [], lagging: false };
  const blockHash = (h) => createHash('sha256').update(`stub block ${h}`).digest('hex');
  const add = (hex, height) => {
    const t = parseTx(hex);
    if (!chain.txs.has(t.txid)) chain.order.push(t.txid);
    chain.txs.set(t.txid, { ...t, hex, height: height ?? null });
    return t.txid;
  };
  const prevout = (i) => chain.txs.get(i.txid)?.vout[i.vout] ?? null;
  const view = (t) => ({
    txid: t.txid, size: t.size, weight: t.weight, fee: 0,
    vin: t.vin.map((i) => ({ txid: i.txid, vout: i.vout, prevout: prevout(i), witness: i.witness, sequence: i.sequence })),
    vout: t.vout,
    status: t.height == null ? { confirmed: false } : { confirmed: true, block_height: t.height, block_hash: blockHash(t.height), block_time: 1_800_000_000 + t.height * 150 },
  });
  // P2MR address (witness v2, bech32m) to script: done by the caller, who registers address -> script.
  const scripts = new Map();
  const touches = (t, spk) => t.vout.some((o) => o.scriptpubkey === spk) || t.vin.some((i) => prevout(i)?.scriptpubkey === spk);

  const server = http.createServer(async (req, res) => {
    const chunks = []; for await (const c of req) chunks.push(c);
    const body = Buffer.concat(chunks).toString();
    const send = (code, data) => { res.writeHead(code, { 'Content-Type': typeof data === 'string' ? 'text/plain' : 'application/json' }); res.end(typeof data === 'string' ? data : JSON.stringify(data)); };
    const path = req.url.split('?')[0];
    try {
      if (path === '/rpc') {
        const { method, params } = JSON.parse(body);
        if (method === 'gettxspendingprevout') {
          return send(200, { result: params[0].map((c) => {
            const spender = [...chain.txs.values()].find((t) => t.height == null && t.vin.some((i) => i.txid === c.txid && i.vout === c.vout));
            return spender ? { ...c, spendingtxid: spender.txid } : c;
          }) });
        }
        if (method === 'getrawtransaction') return send(200, { result: chain.txs.get(params[0]).hex });
        if (method === 'decoderawtransaction') { const t = parseTx(params[0]); return send(200, { result: { txid: t.txid, vin: t.vin.map((i) => ({ txid: i.txid, vout: i.vout, txinwitness: i.witness })), vout: t.vout.map((o, n) => ({ n, value: o.value / 1e8, scriptPubKey: { hex: o.scriptpubkey } })) } }); }
        if (method === 'testmempoolaccept') return send(200, { result: [{ allowed: true }] });
        return send(200, { error: { message: `stub: no ${method}` } });
      }
      if (path === '/ctl/fund') { const { hex, address, scriptpubkey } = JSON.parse(body); scripts.set(address, scriptpubkey); return send(200, add(hex, chain.height)); }
      if (path === '/ctl/mine') { chain.height += 1; for (const t of chain.txs.values()) if (t.height == null) t.height = chain.height; return send(200, String(chain.height)); }
      if (path === '/ctl/lag') { chain.lagging = body === 'on'; return send(200, body); }
      if (path === '/ctl/dump') return send(200, chain.order.map((id) => { const t = chain.txs.get(id); return { txid: id, hex: t.hex, height: t.height, prevouts: t.vin.map(prevout) }; }));
      const p = path.replace(/^\/api\/v1/, '');
      let m;
      if (p === '/blocks/tip/height') return send(200, String(chain.height));
      if (p === '/blocks/tip/hash') return send(200, blockHash(chain.height));
      if (p === '/fees/recommended') return send(200, { halfHourFee: 1 });
      if (p === '/tx' && req.method === 'POST') {
        // As a node does: a transaction that spends a coin another known transaction already spends is rejected.
        const t = parseTx(body.trim());
        const conflict = [...chain.txs.values()].some((o) => o.txid !== t.txid && o.vin.some((a) => t.vin.some((b) => a.txid === b.txid && a.vout === b.vout)));
        if (conflict) return send(400, 'sendrawtransaction RPC error: {"code":-26,"message":"txn-mempool-conflict"}');
        return send(200, add(body.trim()));
      }
      if ((m = p.match(/^\/tx\/([0-9a-f]{64})\/hex$/))) return send(200, chain.txs.get(m[1]).hex);
      if ((m = p.match(/^\/address\/([^/]+)\/txs$/))) {
        const spk = scripts.get(m[1]);
        // With lag on, the explorer has not indexed mempool transactions yet (the node has).
        const list = [...chain.txs.values()].filter((t) => touches(t, spk) && !(chain.lagging && t.height == null))
          .sort((a, b) => (b.height ?? 1e9) - (a.height ?? 1e9));
        // Newest first, mempool first. With ?after_txid= (mempool backend in Electrum mode): 10 per page.
        const after = new URL(req.url, 'http://x').searchParams.get('after_txid');
        if (after != null || PAGED) { const from = after ? list.findIndex((t) => t.txid === after) + 1 : 0; return send(200, list.slice(from, from + 10).map(view)); }
        return send(200, list.map(view));
      }
      if (p.match(/^\/address\/[^/]+\/txs\/chain\//)) return send(200, []);
      send(404, `stub: no ${req.method} ${path}`);
    } catch (e) { send(500, String(e?.stack ?? e)); }
  });
  return new Promise((resolve) => server.listen(port, '127.0.0.1', () => resolve(server)));
}

if (import.meta.url === `file://${process.argv[1]}`) { await startStub(Number(process.argv[2] ?? 8999)); console.log('stub up'); }
