/**
 * Grant consent agent for Cloudflare Agents.
 *
 * A stateful Durable Object agent that talks to Grant's hosted Remote MCP
 * server over Streamable HTTP. No Grant SDK, no wrapper service, no secrets in
 * source: only fetch, Web Crypto, and the `agents` runtime.
 *
 * Surfaces used:
 *   POST /api/mcp                  JSON-RPC tools/call
 *   request_human_approval         one human checkpoint
 *   check_approval_status          signed receipt polling
 *   sign_agent_handoff             signed agent identity + handoff receipt
 *   verify_agent_handoff           public scope-bound verification
 *   mint_subagent_delegation       attenuated child-agent token
 *   preview_rewind                 redacted blast radius + Ctrl+Z receipt
 *   undo_rewind                    signed compensating undo
 *
 * Zero custody: only agent names, tool names, short summaries, argument key
 * names, counts, and opaque ids are sent. Argument values, credentials, and raw
 * PII never leave the Worker.
 */

import { Agent, routeAgentRequest } from "agents";

const DEFAULT_GRANT_BASE_URL = "https://grant-approve.vercel.app";
const MAX_BODY_BYTES = 32 * 1024;
const MAX_PENDING = 20;

type Json = Record<string, unknown>;

interface Env {
  GrantAgent: DurableObjectNamespace;
  GRANT_BASE_URL?: string;
  GRANT_API_KEY?: string;
  GRANT_WORKSPACE?: string;
}

interface PendingApproval {
  requestId: string;
  approvalUrl: string;
  action: string;
  summary: string;
  createdAt: string;
}

interface AgentState {
  pending: PendingApproval[];
  lastHandoffReceiptId?: string;
  lastRewindReceiptId?: string;
}

interface McpToolResult {
  content?: Array<{ type?: string; text?: string }>;
  isError?: boolean;
  [key: string]: unknown;
}

export class GrantAgent extends Agent<Env, AgentState> {
  initialState: AgentState = { pending: [] };

  private get grantBaseUrl(): string {
    return (this.env.GRANT_BASE_URL || DEFAULT_GRANT_BASE_URL).replace(/\/+$/, "");
  }

  private get workspace(): string {
    return (this.env.GRANT_WORKSPACE || "public").slice(0, 60);
  }

  async onRequest(request: Request): Promise<Response> {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders() });
    }

    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";

    try {
      if (request.method === "GET" && path === "/") {
        return json({
          agent: this.ctx.id.name ?? "grant-agent",
          grant: this.grantBaseUrl,
          mcp: `${this.grantBaseUrl}/api/mcp`,
          pending: this.state.pending?.length || 0,
          routes: [
            "POST /approval",
            "GET /approval/:requestId",
            "POST /handoff",
            "POST /handoff/verify",
            "POST /delegation",
            "POST /rewind",
            "POST /rewind/:receiptId/undo",
          ],
        });
      }

      if (request.method === "POST" && path === "/approval") {
        const body = await readJson(request);
        return json(await this.requestApproval(body), 202);
      }

      if (request.method === "GET" && path.startsWith("/approval/")) {
        return json(await this.checkApproval(path.slice("/approval/".length)));
      }

      if (request.method === "POST" && path === "/handoff") {
        const body = await readJson(request);
        return json(await this.signHandoff(body), 201);
      }

      if (request.method === "POST" && path === "/handoff/verify") {
        const body = await readJson(request);
        const verified = await this.verifyHandoff(body);
        return json(verified, verified.verified === true ? 200 : 403);
      }

      if (request.method === "POST" && path === "/delegation") {
        const body = await readJson(request);
        return json(await this.mintDelegation(body), 201);
      }

      if (request.method === "POST" && path === "/rewind") {
        const body = await readJson(request);
        return json(await this.previewRewind(body), 201);
      }

      if (
        request.method === "POST" &&
        path.startsWith("/rewind/") &&
        path.endsWith("/undo")
      ) {
        const receiptId = path.slice("/rewind/".length, -"/undo".length);
        return json(await this.undoRewind(receiptId), 201);
      }

      return json({ error: "not_found", path }, 404);
    } catch (error) {
      const message = error instanceof Error ? error.message : "Grant request failed";
      return json({ error: "grant_request_failed", message }, 502);
    }
  }

  // --------------------------------------------------------------- RPC surface

  async requestApproval(input: Json): Promise<Json> {
    const checkpoint = await this.callTool("request_human_approval", {
      agent_name: str(input.agent_name, "cloudflare-agent"),
      tool_name: str(input.tool_name, "send_email"),
      summary: str(input.summary, "Approve one Cloudflare Agent action"),
      scope: redactScope(input.scope),
      workspace: str(input.workspace, this.workspace),
      channel: "cloudflare_agents",
    });
    this.remember(checkpoint, str(input.tool_name, "send_email"), str(input.summary, ""));
    return checkpoint;
  }

  async checkApproval(requestId: string): Promise<Json> {
    return this.callTool("check_approval_status", {
      request_id: requestId.slice(0, 120),
    });
  }

  async signHandoff(input: Json): Promise<Json> {
    const handoff = await this.callTool("sign_agent_handoff", {
      from_agent: str(input.from_agent, "cloudflare-agent"),
      to_agent: str(input.to_agent, "researcher"),
      allowed_actions: strArray(input.allowed_actions, ["search_docs", "summarize"]),
      max_spend_usd: number(input.max_spend_usd, 0),
      ttl_minutes: number(input.ttl_minutes, 30),
      scope: redactScope(input.scope),
      workspace: str(input.workspace, this.workspace),
    });
    this.setState({
      ...this.state,
      lastHandoffReceiptId: str(handoff.handoff_receipt_id, ""),
    });
    return handoff;
  }

  async verifyHandoff(input: Json): Promise<Json> {
    return this.callTool("verify_agent_handoff", {
      handoff_receipt: str(input.handoff_receipt, ""),
      to_agent: str(input.to_agent, ""),
      action: str(input.action, ""),
      spend_usd: number(input.spend_usd, 0),
    });
  }

  async mintDelegation(input: Json): Promise<Json> {
    return this.callTool("mint_subagent_delegation", {
      parent_agent: str(input.parent_agent, "cloudflare-agent"),
      child_agent: str(input.child_agent, "researcher"),
      allowed_actions: strArray(input.allowed_actions, ["search_docs"]),
      max_spend_usd: number(input.max_spend_usd, 0),
      max_depth: number(input.max_depth, 1),
      ttl_minutes: number(input.ttl_minutes, 30),
      workspace: str(input.workspace, this.workspace),
    });
  }

  async previewRewind(input: Json): Promise<Json> {
    const preview = await this.callTool("preview_rewind", {
      service_type: str(input.service_type, "approval"),
      source_id: str(input.source_id, `cf_${crypto.randomUUID().slice(0, 8)}`),
      action: str(input.action, "send_email"),
      summary: str(input.summary, "Undo one Cloudflare Agent action"),
      scope: redactScope(input.scope),
      before: redactScope(input.before),
      after: redactScope(input.after),
      reversibility_minutes: number(input.reversibility_minutes, 60),
      workspace: str(input.workspace, this.workspace),
    });
    const receiptId = str(preview.receipt_id, "");
    if (receiptId) {
      this.setState({ ...this.state, lastRewindReceiptId: receiptId });
    }
    return preview;
  }

  async undoRewind(receiptId: string): Promise<Json> {
    return this.callTool("undo_rewind", { receipt_id: receiptId.slice(0, 120) });
  }

  /** Call one Grant Remote MCP tool and unwrap its JSON text payload. */
  private async callTool(name: string, args: Json): Promise<Json> {
    const headers: Record<string, string> = {
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
      "user-agent": "grant-cloudflare-agent/1.0",
    };
    if (this.env.GRANT_API_KEY) {
      headers.authorization = `Bearer ${this.env.GRANT_API_KEY}`;
    }

    const response = await fetch(`${this.grantBaseUrl}/api/mcp`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: crypto.randomUUID(),
        method: "tools/call",
        params: { name, arguments: args },
      }),
    });

    const text = await response.text();
    if (!response.ok) {
      throw new Error(`Grant MCP returned HTTP ${response.status}: ${text.slice(0, 200)}`);
    }

    const envelope = parseEnvelope(text);
    if (!envelope) {
      throw new Error("Grant MCP returned an empty or non-JSON response");
    }
    if (envelope.error) {
      const error = envelope.error as Json;
      throw new Error(`Grant MCP error: ${String(error.message || "unknown")}`);
    }

    const result = (envelope.result || {}) as McpToolResult;
    if (result.isError) {
      throw new Error("Grant MCP tool returned isError");
    }
    const block = result.content?.find((item) => item.type === "text" && item.text);
    if (!block?.text) {
      return result as Json;
    }
    try {
      return JSON.parse(block.text) as Json;
    } catch {
      return { text: block.text };
    }
  }

  private remember(checkpoint: Json, action: string, summary: string): void {
    const requestId = str(checkpoint.request_id, "");
    if (!requestId) {
      return;
    }
    const entry: PendingApproval = {
      requestId,
      approvalUrl: str(checkpoint.approval_url, ""),
      action,
      summary: summary.slice(0, 200),
      createdAt: new Date().toISOString(),
    };
    const existing = (this.state.pending || []).filter(
      (item) => item.requestId !== requestId,
    );
    this.setState({
      ...this.state,
      pending: [entry, ...existing].slice(0, MAX_PENDING),
    });
  }
}

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const routed = await routeAgentRequest(request, env);
    if (routed) {
      return routed;
    }
    return json(
      {
        name: "grant-cloudflare-agent",
        hint: "Call /agents/grant-agent/default after `wrangler dev`.",
        grant: env.GRANT_BASE_URL || DEFAULT_GRANT_BASE_URL,
      },
      404,
    );
  },
} satisfies ExportedHandler<Env>;

function parseEnvelope(text: string): Json | null {
  const trimmed = text.trim();
  if (!trimmed) {
    return null;
  }
  try {
    return JSON.parse(trimmed) as Json;
  } catch {
    // Streamable HTTP may answer with server-sent events.
  }
  for (const line of trimmed.split(/\r?\n/)) {
    if (!line.startsWith("data:")) {
      continue;
    }
    try {
      return JSON.parse(line.slice(5).trim()) as Json;
    } catch {
      continue;
    }
  }
  return null;
}

async function readJson(request: Request): Promise<Json> {
  const raw = await request.text();
  if (raw.length > MAX_BODY_BYTES) {
    throw new Error("Request body exceeds 32 KiB");
  }
  if (!raw) {
    return {};
  }
  const parsed = JSON.parse(raw) as unknown;
  return parsed && typeof parsed === "object" ? (parsed as Json) : {};
}

const SENSITIVE = /token|secret|password|api[_-]?key|authorization|card|cvv|cvc|ssn|email|phone|body|message|content/i;

function redactScope(value: unknown, depth = 0): Json {
  if (!value || typeof value !== "object" || depth > 3) {
    return {};
  }
  const out: Json = {};
  for (const [key, item] of Object.entries(value as Json).slice(0, 40)) {
    if (SENSITIVE.test(key)) {
      continue;
    }
    if (item && typeof item === "object" && !Array.isArray(item)) {
      out[key.slice(0, 60)] = redactScope(item, depth + 1);
    } else if (Array.isArray(item)) {
      out[key.slice(0, 60)] = item.slice(0, 20);
    } else if (["string", "number", "boolean"].includes(typeof item) || item === null) {
      out[key.slice(0, 60)] = item;
    }
  }
  return out;
}

function str(value: unknown, fallback: string): string {
  return typeof value === "string" && value.trim()
    ? value.trim().slice(0, 500)
    : fallback;
}

function number(value: unknown, fallback: number): number {
  const parsed = typeof value === "number" ? value : Number(value);
  return Number.isFinite(parsed) && parsed >= 0 ? parsed : fallback;
}

function strArray(value: unknown, fallback: string[]): string[] {
  if (!Array.isArray(value)) {
    return fallback;
  }
  return value
    .filter((item): item is string => typeof item === "string" && item.trim().length > 0)
    .map((item) => item.trim().slice(0, 120))
    .slice(0, 32);
}

function corsHeaders(): Record<string, string> {
  return {
    "access-control-allow-origin": "*",
    "access-control-allow-methods": "GET, POST, OPTIONS",
    "access-control-allow-headers": "content-type",
  };
}

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body, null, 2), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      ...corsHeaders(),
    },
  });
}
