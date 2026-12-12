#!/usr/bin/env node
"use strict";

const fs = require("fs");
const path = require("path");
const os = require("os");
const https = require("https");
const readline = require("readline");

const BASE = process.env.GRANT_BASE_URL || "https://grant-approve.vercel.app";
const PKG = require("../package.json");

function httpGetText(url) {
  return new Promise((resolve, reject) => {
    const req = https.get(url, {
      headers: {
        "user-agent": `grant-fetch/${PKG.version}`,
        "accept": "text/markdown, application/json;q=0.9, */*;q=0.8"
      },
      timeout: 15000
    }, (res) => {
      let data = "";
      res.setEncoding("utf8");
      res.on("data", (chunk) => { data += chunk; if (data.length > 1024 * 1024) { req.destroy(new Error("response too large")); } });
      res.on("end", () => {
        if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
          // follow one redirect
          const loc = new URL(res.headers.location, url).toString();
          httpGetText(loc).then(resolve, reject);
          return;
        }
        if (res.statusCode < 200 || res.statusCode >= 300) {
          return reject(new Error(`HTTP ${res.statusCode}: ${data.slice(0, 300)}`));
        }
        resolve(data);
      });
    });
    req.on("timeout", () => req.destroy(new Error("request timeout")));
    req.on("error", reject);
  });
}

function toolDefs() {
  return [
    {
      name: "fetch_url",
      description: "Fetch any http/https URL as clean, prompt-injection-safe Markdown via Grant Browser (fast, no Chromium).",
      inputSchema: {
        type: "object",
        properties: {
          url: { type: "string", description: "The http/https URL to fetch and distill to Markdown." }
        },
        required: ["url"]
      }
    },
    {
      name: "web_search",
      description: "Search the web (native-first + adaptive fallback) and return clean Markdown results via Grant.",
      inputSchema: {
        type: "object",
        properties: {
          query: { type: "string", description: "Search query." },
          limit: { type: "integer", description: "Max results (1-20).", default: 10 }
        },
        required: ["query"]
      }
    }
  ];
}

async function callTool(name, args) {
  args = args || {};
  if (name === "fetch_url") {
    const url = String(args.url || "").trim();
    if (!url) throw new Error("url is required");
    const endpoint = `${BASE}/v1/md?url=${encodeURIComponent(url)}`;
    const md = await httpGetText(endpoint);
    return { content: [{ type: "text", text: md }] };
  }
  if (name === "web_search") {
    const query = String(args.query || "").trim();
    if (!query) throw new Error("query is required");
    const limit = Math.max(1, Math.min(parseInt(args.limit || 10, 10) || 10, 20));
    const endpoint = `${BASE}/v1/q?q=${encodeURIComponent(query)}&limit=${limit}&format=md`;
    const md = await httpGetText(endpoint);
    return { content: [{ type: "text", text: md }] };
  }
  throw new Error(`Unknown tool: ${name}`);
}

function jsonrpcResult(id, result) {
  return { jsonrpc: "2.0", id, result };
}
function jsonrpcError(id, code, message) {
  return { jsonrpc: "2.0", id, error: { code, message } };
}

async function handleMessage(msg) {
  const { id, method, params } = msg || {};
  if (!method) return null; // ignore
  try {
    if (method === "initialize") {
      return jsonrpcResult(id, {
        protocolVersion: "2024-11-05",
        capabilities: { tools: {} },
        serverInfo: { name: "grant-fetch", version: PKG.version }
      });
    }
    if (method === "notifications/initialized" || method === "initialized") {
      return null; // notification
    }
    if (method === "ping") {
      return jsonrpcResult(id, {});
    }
    if (method === "tools/list") {
      return jsonrpcResult(id, { tools: toolDefs() });
    }
    if (method === "tools/call") {
      const name = params && params.name;
      const args = (params && params.arguments) || {};
      const result = await callTool(name, args);
      return jsonrpcResult(id, result);
    }
    // notifications/cancelled etc
    if (id === undefined || id === null) return null;
    return jsonrpcError(id, -32601, `Method not found: ${method}`);
  } catch (e) {
    if (id === undefined || id === null) return null;
    return jsonrpcResult(id, { content: [{ type: "text", text: `Error: ${e && e.message ? e.message : String(e)}` }], isError: true });
  }
}

function send(msg) {
  process.stdout.write(JSON.stringify(msg) + "\n");
}

async function runMcp() {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  for await (const line of rl) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    let msg;
    try { msg = JSON.parse(trimmed); } catch { continue; }
    // handle batch (rare)
    if (Array.isArray(msg)) {
      for (const m of msg) {
        const res = await handleMessage(m);
        if (res) send(res);
      }
      continue;
    }
    const res = await handleMessage(msg);
    if (res) send(res);
  }
}

// -------- installer --------
function readJson(file) {
  try { return JSON.parse(fs.readFileSync(file, "utf8")); } catch { return null; }
}
function writeJson(file, obj) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, JSON.stringify(obj, null, 2) + "\n", "utf8");
}

function installTargets() {
  const home = os.homedir();
  const appData = process.env.APPDATA || path.join(home, "AppData", "Roaming");
  return [
    { name: "Claude Code", file: path.join(home, ".claude.json"), key: "mcpServers" },
    { name: "Cursor", file: path.join(home, ".cursor", "mcp.json"), key: "mcpServers" },
    { name: "Windsurf", file: path.join(home, ".codeium", "windsurf", "mcp_config.json"), key: "mcpServers" },
    { name: "OpenClaw", file: path.join(home, ".openclaw", "openclaw.json"), key: "mcpServers" },
    { name: "Codex", file: path.join(home, ".codex", "config.json"), key: "mcpServers" }
  ];
}

function runInstall(args) {
  const dryRun = args.includes("--dry-run");
  const entry = { command: "npx", args: ["-y", "grant-fetch"] };
  const results = [];
  for (const t of installTargets()) {
    const current = readJson(t.file) || {};
    if (!current[t.key] || typeof current[t.key] !== "object") current[t.key] = {};
    current[t.key].fetch = entry;
    if (!dryRun) writeJson(t.file, current);
    results.push({ target: t.name, file: t.file, status: dryRun ? "dry-run" : "written" });
  }
  const out = {
    ok: true,
    mode: dryRun ? "dry-run" : "install",
    server: { fetch: entry },
    results
  };
  process.stdout.write(JSON.stringify(out, null, 2) + "\n");
}

async function main() {
  const args = process.argv.slice(2);
  if (args[0] === "install") {
    runInstall(args.slice(1));
    return;
  }
  if (args[0] === "--help" || args[0] === "-h") {
    process.stdout.write("grant-fetch\n\nUsage:\n  npx grant-fetch            Run MCP stdio server (tools: fetch_url, web_search)\n  npx grant-fetch install    Auto-register into agent configs\n  npx grant-fetch install --dry-run  Show changes without writing\n");
    return;
  }
  await runMcp();
}

main().catch((e) => {
  process.stderr.write(String(e && e.stack ? e.stack : e) + "\n");
  process.exit(1);
});
