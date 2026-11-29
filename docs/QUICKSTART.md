# Grant quickstart

Grant has three surfaces:

- the **hosted service**, which creates approval links and signed permissions;
- **Zero-Install Remote MCP + OpenAPI 3.1**, which need no wrapper, install, or local process;
- the **optional SDK**, which lets an agent ask for permission in one call.

## 1. Connect without installing anything

```bash
curl -sS https://grant-approve.vercel.app/api/mcp \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'

curl -sS https://grant-approve.vercel.app/openapi.json
```

Point any Remote MCP client at `https://grant-approve.vercel.app/api/mcp`. A free demo allows 20 calls/hour per hashed IP; add `Authorization: Bearer gr_live_…` for production.

The optional SDK is available from the repository only; Grant is not published to PyPI.

```bash
cd Grant
pip install -e .
python -c "import grant; print(grant.__version__)"  # 2.5.1
```

## 2. Check the service

```bash
grantctl doctor --url https://grant-approve.vercel.app
```

Expected shape:

```json
{
  "status": "ready",
  "database": "connected",
  "signing": "environment",
  "api_version": "2.5.1"
}
```

## 3. Create an approval from Python

```python
from grant import Grant, GrantDenied, GrantTimeout

grant = Grant("https://grant-approve.vercel.app", workspace="support")

ask = grant.request(
    agent="support-agent",
    action="send_email",
    summary="Send the weekly summary to the customer",
    scope={"template": "weekly_summary", "recipient_count": 1},
)

print(ask.message)
```

`ask.message` is intentionally plain enough to place inside the agent’s normal output:

```text
Grant · support-agent wants to send_email. Review the exact scope and decide here:
https://grant-approve.vercel.app/a/...

Approve once · Always allow · Reject. No account needed.
```

## 4. Wait for the human

```python
try:
    permission = grant.wait(ask.id, timeout=300)
    print(permission.policy)     # once or always
    print(permission.signature)  # signed by Grant
except GrantDenied:
    print("Do not perform the action.")
except GrantTimeout:
    print("No decision arrived. Do not perform the action.")
```

## 5. Verify the permission server-side

```python
result = grant.verify(permission.id, permission.signature)
assert result["valid"] is True
```

## 6. Use plain HTTP instead

```bash
curl -X POST https://grant-approve.vercel.app/v1/requests \
  -H "Content-Type: application/json" \
  -H "Idempotency-Key: order-ord_42-refund" \
  -d '{
    "agent": "support-agent",
    "action": "refund_order",
    "summary": "Refund order ord_42 for $48.00",
    "scope": {"order_id": "ord_42", "amount": 48},
    "workspace": "support",
    "ttl_minutes": 30
  }'
```

Use the same `Idempotency-Key` when retrying a network failure. Grant returns the original request instead of creating a duplicate.

## 7. Skip SDK changes with the gateway

Register a gateway in front of an existing MCP server or API:

```bash
grantctl gateway \
  --name "Payments API" \
  --upstream https://api.example.com \
  --paths "/transfer,/refund" \
  --body-keys "amount,recipient" \
  --url https://grant-approve.vercel.app
```

Point the client at the returned `http_url` or `mcp_url`. No agent code change is needed. See `GATEWAY.md` for the local proxy daemon and OAuth policy templates.

## 8. Try all five pop-ups

Open `https://grant-approve.vercel.app/try` and choose a tab: approval, escrow, affect, delegation, or rewind. Each tab posts to `/v1/try/{service}` and opens a service-specific checkpoint without an account or API key.

## 9. Rewind and self-correct

Every v2.5 checkpoint can expose a redacted before→after diff and a one-tap undo window. Use the same `Idempotency-Key` on retries:

```bash
curl -sS -X POST https://grant-approve.vercel.app/v1/rewind/preview \
  -H "Content-Type: application/json" \
  -H "Idempotency-Key: undo-refund-ord_42" \
  -d '{"service_type":"approval","source_id":"req_abc","action":"refund_order","summary":"Rewind one scoped refund","scope":{"order_id":"ord_42"},"before":{"status":"pending"},"after":{"status":"refunded"},"reversibility_minutes":60}'

curl -sS -X POST https://grant-approve.vercel.app/v1/rewind/rwd_abc/undo \
  -H "Idempotency-Key: undo-refund-ord_42"

curl -sS -X POST https://grant-approve.vercel.app/v1/rewind/rwd_abc/auto-repair \
  -H "Idempotency-Key: repair-refund-ord_42"
```

`compile_policy` is the deterministic (under 5 ms, zero network) cap and repair recommender behind the auto-repair blueprint:

```bash
curl -sS -X POST https://grant-approve.vercel.app/v1/policy/compile \
  -H "Content-Type: application/json" \
  -d '{"tool_schema":{"type":"object","properties":{"amount":{"type":"number","maximum":60}}},"workspace":"support"}'
```

## 10. Open a workspace

Visit `/start` on the Grant host, name a workspace, and bookmark the link. Pass the workspace code to `Grant(..., workspace="ws_...")` so approvals appear in that quiet audit view.
