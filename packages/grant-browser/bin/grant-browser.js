#!/usr/bin/env node
/* Grant Agent Browser CLI (zero deps, Node 18+) */
const fs = require('fs');
const path = require('path');
const os = require('os');

const DEFAULT_URL = process.env.GRANT_MCP_URL || 'https://grant-approve.vercel.app/api/mcp';
const HOME = os.homedir();

function readJson(file) {
  try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch { return null; }
}
function writeJson(file, obj) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, JSON.stringify(obj, null, 2) + '\n', 'utf8');
}

function detectTargets() {
  const targets = [];
  const claude = path.join(HOME, '.claude.json');
  targets.push({ name: 'claude', file: claude, kind: 'json', key: 'mcpServers' });
  const cursor = path.join(HOME, '.cursor', 'mcp.json');
  targets.push({ name: 'cursor', file: cursor, kind: 'json', key: 'mcpServers' });
  const windsurf = path.join(HOME, '.codeium', 'windsurf', 'mcp_config.json');
  targets.push({ name: 'windsurf', file: windsurf, kind: 'json', key: 'mcpServers' });
  const openclaw = path.join(HOME, '.openclaw', 'mcp.json');
  targets.push({ name: 'openclaw', file: openclaw, kind: 'json', key: 'mcpServers' });
  // codex: prefer json config if present, else toml
  const codexJson = path.join(HOME, '.codex', 'mcp.json');
  const codexToml = path.join(HOME, '.codex', 'config.toml');
  if (fs.existsSync(codexJson) || !fs.existsSync(codexToml)) {
    targets.push({ name: 'codex', file: codexJson, kind: 'json', key: 'mcpServers' });
  } else {
    targets.push({ name: 'codex', file: codexToml, kind: 'toml', key: 'mcp_servers' });
  }
  return targets;
}

function mergeJsonTarget(target, dryRun) {
  const file = target.file;
  const existed = fs.existsSync(file);
  let obj = readJson(file);
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) obj = {};
  const key = target.key || 'mcpServers';
  if (!obj[key] || typeof obj[key] !== 'object') obj[key] = {};
  if (obj[key].grant) {
    return { target: target.name, file, changed: false, reason: 'already_configured' };
  }
  obj[key].grant = { url: DEFAULT_URL };
  if (!dryRun) writeJson(file, obj);
  return { target: target.name, file, changed: true, created: !existed, dryRun };
}

function mergeTomlTarget(target, dryRun) {
  const file = target.file;
  const existed = fs.existsSync(file);
  let text = '';
  try { text = fs.readFileSync(file, 'utf8'); } catch { text = ''; }
  if (text.includes('[mcp_servers.grant]') || text.includes('[mcpServers.grant]')) {
    return { target: target.name, file, changed: false, reason: 'already_configured' };
  }
  const block = `\n[mcp_servers.grant]\nurl = "${DEFAULT_URL}"\n`;
  const next = text ? (text.replace(/\s*$/, '') + block) : block.trimStart();
  if (!dryRun) {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, next, 'utf8');
  }
  return { target: target.name, file, changed: true, created: !existed, dryRun };
}

async function cmdInstall(args) {
  const dryRun = args.includes('--dry-run');
  const targets = detectTargets();
  const results = [];
  for (const t of targets) {
    try {
      results.push(t.kind === 'toml' ? mergeTomlTarget(t, dryRun) : mergeJsonTarget(t, dryRun));
    } catch (e) {
      results.push({ target: t.name, file: t.file, changed: false, error: String(e && e.message || e) });
    }
  }
  const out = { ok: true, command: 'install', dryRun, mcp_url: DEFAULT_URL, results };
  console.log(JSON.stringify(out, null, 2));
}

async function readStdin() {
  const chunks = [];
  for await (const chunk of process.stdin) chunks.push(chunk);
  return Buffer.concat(chunks).toString('utf8');
}

async function cmdProxy() {
  // stdio JSON-RPC proxy: forward each line/object to remote MCP endpoint
  const input = await readStdin();
  const trimmed = input.trim();
  if (!trimmed) return;
  // handle batch or single
  let payload;
  try { payload = JSON.parse(trimmed); } catch {
    process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }));
    return;
  }
  const res = await fetch(DEFAULT_URL, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'accept': 'application/json' },
    body: JSON.stringify(payload),
  });
  const text = await res.text();
  process.stdout.write(text);
}

async function main() {
  const args = process.argv.slice(2);
  if (args[0] === 'install') return cmdInstall(args.slice(1));
  if (args[0] === 'help' || args[0] === '--help' || args[0] === '-h') {
    console.log('grant-browser install [--dry-run]\ngrant-browser   (stdio MCP proxy to Grant)');
    return;
  }
  // default: stdio proxy
  return cmdProxy();
}

main().catch((e) => {
  console.error(String(e && e.stack || e));
  process.exit(1);
});
