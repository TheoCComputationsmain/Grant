#!/usr/bin/env node
/* Zero-dependency stdio JSON-RPC -> Grant MCP HTTP bridge */
const readline = require('readline');

const ENDPOINT = process.env.GRANT_MCP_URL || 'https://grant-approve.vercel.app/api/mcp';

async function postJson(body) {
  const res = await fetch(ENDPOINT, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'accept': 'application/json' },
    body: JSON.stringify(body),
  });
  const text = await res.text();
  try { return JSON.parse(text); } catch { return { jsonrpc: '2.0', id: body?.id ?? null, error: { code: -32000, message: text.slice(0, 500) } }; }
}

function write(msg) {
  process.stdout.write(JSON.stringify(msg) + '\n');
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on('line', async (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  let msg;
  try { msg = JSON.parse(trimmed); } catch {
    return write({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } });
  }
  try {
    const out = await postJson(msg);
    // notifications may not require a response; but if caller sent id, respond.
    if (msg && Object.prototype.hasOwnProperty.call(msg, 'id')) write(out);
  } catch (err) {
    if (msg && Object.prototype.hasOwnProperty.call(msg, 'id')) {
      write({ jsonrpc: '2.0', id: msg.id ?? null, error: { code: -32000, message: String(err && err.message || err) } });
    }
  }
});
