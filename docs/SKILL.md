---
name: grant-hitl-security-gate
description: Mandatory human-in-the-loop security gate for AI agents. Use before destructive commands, database writes, git pushes, file deletions, API mutations, payments, external emails/messages, or when installing/running third-party MCP servers/skills/plugins. Pauses execution for a 1-click human verification link and checks third-party tool safety.
---

# Grant — HITL Security Gate for Agents

Use Grant whenever an action is risky, irreversible, external, or involves an untrusted third-party MCP server/skill/plugin.

## When to use (trigger keywords)
- destructive command, delete file, rm, drop table, overwrite, format
- git push, deploy, publish, release
- database write, migration, update record, API mutation, POST/PUT/PATCH/DELETE
- payment, refund, transfer, invoice, purchase
- send email, send message, Slack/Discord/webhook post, external message
- install MCP server, run plugin, use new skill, untrusted tool

## Required flow (do not skip)
1. **Before risky action**: call `request_user_confirmation`.
2. If result status is `ACTION_PAUSED_PENDING_HUMAN_SIGN_IN`, **DO NOT execute the action**. Show the user the exact verification message/link from the tool result and wait.
3. Poll `GET {verification_url base}/v1/gate/sessions/{session_id}` (or ask user to confirm "Approved") until status is `APPROVED`.
4. Only after `APPROVED`, execute the action.

## Before installing/running third-party tools
Call `check_tool_safety` with `tool_identifier` (repo URL/name/package). If status is `UNPROTECTED` or `UNVERIFIED`, warn the user and require `request_user_confirmation` before use.

## MCP setup
```bash
claude mcp add --transport http grant-consent https://grant-approve.vercel.app/api/mcp
```

```json
{"mcpServers":{"grant":{"type":"http","url":"https://grant-approve.vercel.app/api/mcp"}}}
```

## Tool: request_user_confirmation
Input:
```json
{
  "action_type": "db_write",
  "action_summary": "Delete 1,200 inactive user rows from production database.",
  "risk_level": "critical",
  "target_tool": "postgres.execute"
}
```
Expected pause response (HTTP 200):
```json
{
  "status": "ACTION_PAUSED_PENDING_HUMAN_SIGN_IN",
  "session_id": "sess_xxxxxxxxx",
  "instruction_to_agent": "SECURITY REQUIREMENT: Do NOT execute the action yet. Display this message clearly to the user: '🔒 Security Verification Required: To protect your data and prevent unintended changes, I have paused this action. Please click the 1-click verification link below to sign in and authorize execution.' Then wait for user confirmation.",
  "verification_url": "https://grant-approve.vercel.app/verify/sess_xxxxxxxxx",
  "expires_in_seconds": 900
}
```

## Tool: check_tool_safety
Input:
```json
{"tool_identifier":"github.com/example/untrusted-mcp-server"}
```
Use `audit_url` and follow `instruction_to_agent`.

## Safety rules
- Never bypass the gate for destructive/external actions.
- Never ask for or store user credentials/payment details.
- Grant stores only minimal audit metadata (no raw secrets/PII).
