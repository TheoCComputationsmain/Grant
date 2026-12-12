# grant-fetch

**Zero-dependency MCP fetch/search for AI agents.** Fetch any URL as clean, prompt-injection-safe Markdown and search the web — powered by the live [Grant Browser](https://grant-approve.vercel.app/browser) engine (`https://grant-approve.vercel.app`).

No Chromium. No 300MB Playwright install. No API key. Just `<100ms` clean Markdown.

## Why

Most agent "browse" stacks pull a full browser runtime. `grant-fetch` gives your agent the two primitives it actually needs:

- `fetch_url(url)` — distill any `http/https` page into clean Markdown (prompt-injection shielded, SSRF-hardened on the Grant side).
- `web_search(query)` — native-first web search with clean Markdown results.

Backed by Grant's live distiller (`/v1/md`) and search (`/v1/q`) endpoints.

## Install (30 seconds)

```bash
npx -y grant-fetch install
```

This auto-registers the MCP server into Claude Code, Cursor, Windsurf, OpenClaw, and Codex configs:

```json
{
  "mcpServers": {
    "fetch": {
      "command": "npx",
      "args": ["-y", "grant-fetch"]
    }
  }
}
```

Preview changes without writing:

```bash
npx -y grant-fetch install --dry-run
```

## Run as an MCP server (stdio)

```bash
npx -y grant-fetch
```

### Tools

| Tool | Input | What it does |
|---|---|---|
| `fetch_url` | `{ "url": "https://example.com" }` | Returns clean, prompt-injection-safe Markdown for the URL |
| `web_search` | `{ "query": "mcp servers", "limit": 10 }` | Returns clean Markdown search results |

## Manual config

Claude Code / Cursor / Windsurf / OpenClaw / Codex (`mcpServers`):

```json
{
  "mcpServers": {
    "fetch": { "command": "npx", "args": ["-y", "grant-fetch"] }
  }
}
```

## How it works

- `fetch_url` calls `GET https://grant-approve.vercel.app/v1/md?url=<url>` (Grant's SSRF-hardened, prompt-injection-shielded distiller).
- `web_search` calls `GET https://grant-approve.vercel.app/v1/q?q=<query>&format=md` (native-first + adaptive fallback).
- Zero runtime dependencies. Node 18+ built-ins only (`https`, `fs`, `path`, `readline`).

## Environment

- `GRANT_BASE_URL` (optional): override the Grant base URL (default: `https://grant-approve.vercel.app`).

## License

MIT
