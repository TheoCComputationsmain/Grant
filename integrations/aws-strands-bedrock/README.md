# Grant for AWS Strands Agents & Bedrock AgentCore Gateway

Connect **AWS Strands Agents** and **Amazon Bedrock AgentCore Gateway** to Grant's
hosted Remote MCP server so every high-stakes tool call gets a human checkpoint,
a signed handoff receipt, and a one-tap Ctrl+Z undo.

**Grant base URL:** `https://grant-approve.vercel.app`
**Remote MCP (Streamable HTTP):** `https://grant-approve.vercel.app/api/mcp`
**OpenAPI 3.1:** `https://grant-approve.vercel.app/openapi.json`

The example is a single standard-library Python file. Strands and the MCP client
are optional imports, so the HTTP walkthrough runs with nothing installed and no
AWS credentials.

## What it does

| Step | Grant surface | AWS usage |
| --- | --- | --- |
| Human approval | `POST /v1/approvals` + `GET /v1/approvals/{id}` | Strands tool call or direct Lambda call |
| Receipt verification | `POST /v1/receipts/verify` | Gate the downstream tool |
| Scoped delegation | `POST /v1/delegation/mint` | Child Strands agent / AgentCore runtime |
| Signed handoff | `POST /v1/handoffs/sign` + `/verify` | Planner → researcher transfer |
| Ctrl+Z rewind | `POST /v1/rewind/preview` + `/undo` | Post-action undo receipt |

`POST /v1/rewind/preview` is the live production stage route. There is no
separate `/v1/rewind/stage` endpoint.

## Files

```text
integrations/aws-strands-bedrock/
├── README.md
├── requirements.txt
└── grant_strands_example.py
```

## 1. Run the HTTP walkthrough (no AWS)

```bash
cd integrations/aws-strands-bedrock
python grant_strands_example.py --demo
```

This creates a real checkpoint, mints a delegation token, signs and verifies a
handoff receipt, and stages a rewind preview. It never sends an email or moves
money. Add `--wait` to poll the approval until a human decides.

The public demo tier is rate-limited to 20 calls/hour and needs no key. For a
production workspace:

```bash
export GRANT_API_KEY=gr_live_...
export GRANT_WORKSPACE=ops
```

## 2. Connect a Strands Agent over MCP

Install Strands MCP support and AWS model access:

```bash
pip install -r requirements.txt
export AWS_REGION=us-east-1
# Plus the usual AWS credential chain (SSO, profile, or role).
```

List Grant's tools without invoking a model:

```bash
python grant_strands_example.py --list-tools
```

Run the agent:

```bash
python grant_strands_example.py --strands
```

The relevant Strands wiring is small:

```python
from mcp.client.streamable_http import streamablehttp_client
from strands import Agent
from strands.tools.mcp import MCPClient

GRANT_MCP_URL = "https://grant-approve.vercel.app/api/mcp"
HEADERS = {"Authorization": "Bearer gr_live_..."}  # omit for the demo tier

mcp_client = MCPClient(
    lambda: streamablehttp_client(GRANT_MCP_URL, headers=HEADERS or None)
)

with mcp_client:
    tools = mcp_client.list_tools_sync()   # 14 Grant tools
    agent = Agent(tools=tools, system_prompt=SYSTEM_PROMPT)
    agent("Create one approval checkpoint for a refund email and stop while pending.")
```

The server is stateless JSON-RPC over `POST /api/mcp`; Strands keeps the session
for the duration of the `with` block. Tools include `request_human_approval`,
`check_approval_status`, `create_escrow_bundle`, `request_affect_state`,
`mint_subagent_delegation`, `verify_subagent_delegation`, `sign_agent_handoff`,
`verify_agent_handoff`, `compile_policy`, `preview_rewind`, `undo_rewind`, and
`emit_auto_repair`.

## 3. Front Grant with Bedrock AgentCore Gateway

AgentCore Gateway can expose Grant as an MCP target so every runtime in your
account reaches one governed endpoint. The exact CLI flags vary by AgentCore
release; confirm against the current [AgentCore Gateway docs](https://docs.aws.amazon.com/bedrock-agentcore/).

```bash
# 1. Create the gateway (MCP protocol, no inbound auth for a spike).
aws bedrock-agentcore-control create-gateway \
  --name grant-consent-gateway \
  --role-arn arn:aws:iam::<account-id>:role/<agentcore-gateway-role> \
  --protocol-type MCP \
  --authorizer-type NONE

# 2. Add Grant's Remote MCP server as a target.
aws bedrock-agentcore-control create-gateway-target \
  --gateway-identifier <gateway-id> \
  --name grant-remote-mcp \
  --target-configuration '{
    "mcp": {
      "mcpServer": {
        "endpoint": "https://grant-approve.vercel.app/api/mcp"
      }
    }
  }'

# 3. Read the gateway endpoint.
aws bedrock-agentcore-control get-gateway \
  --gateway-identifier <gateway-id>
```

Then point the same Strands client at the gateway:

```bash
python grant_strands_example.py --strands \
  --gateway https://<gateway-id>.gateway.bedrock-agentcore.<region>.amazonaws.com/mcp
```

If your gateway requires inbound auth, add an AgentCore authorizer and pass its
token through the `transport()` headers in `run_mcp`. For a production Grant
workspace, keep `GRANT_API_KEY` in AWS Secrets Manager and inject it into the
outbound header at the gateway or runtime — never bake it into source.

### IAM notes

- The gateway execution role needs `bedrock-agentcore:*` permissions scoped to
  the gateway and its targets.
- A Strands agent running on AgentCore Runtime or Lambda needs `bedrock:InvokeModel`
  for its model and network egress to the gateway or Grant.
- Grant verifies bearer keys itself; the AWS role does not replace a Grant key
  for private workspaces.

## 4. Use it from Lambda or Step Functions

`GrantDirectClient` has no third-party dependencies, so it runs unchanged in a
Lambda function:

```python
from grant_strands_example import GrantDirectClient

client = GrantDirectClient(api_key=os.environ["GRANT_API_KEY"])

checkpoint = client.create_approval(
    agent="lambda-refund-agent",
    action="issue_refund",
    summary="Refund order ORD-4821 for 48 USD",
    scope={"order_ref": "ORD-4821", "amount": 48, "currency": "USD"},
)

if checkpoint["status"] == "pending":
    return {"statusCode": 202, "body": json.dumps({
        "approval_url": checkpoint["approval_url"],
        "request_id": checkpoint["request_id"],
    })}

receipt = checkpoint.get("signed_receipt", "")
if receipt and not client.verify_receipt(receipt, checkpoint["request_id"])["valid"]:
    raise RuntimeError("Grant receipt failed verification")
```

For a two-step workflow, create the checkpoint in one Lambda, then resume from a
Step Functions callback or a `GET /v1/approvals/{request_id}` poll after the
human decides. Do not execute the downstream action until the receipt verifies.

## Zero-custody contract

The example sends only:

- agent names, tool names, and a short human-readable summary
- argument **key names**, counts, and opaque ids
- delegation and handoff bounds (allowed actions, spend, depth, TTL)
- before/after status labels for rewind

It never sends argument values, email bodies, attachments, credentials, card
numbers, or raw customer PII. Grant hashes scope and returns signed receipts
with digests, never raw scope values.

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| `pip install` fails | Python < 3.10 | Use Python 3.10+ |
| `Strands MCP support is not installed` | Extra not installed | `pip install 'strands-agents[mcp]'` |
| `ValidationException` from Bedrock | No model access in region | Enable the model in Bedrock console |
| `403` with `required_tier` | Workspace plan lock | Upgrade the workspace |
| `403` on handoff verify | Expired or out-of-scope receipt | Read `reasons`; request a new receipt |
| `429` | Demo rate limit | Wait or add `GRANT_API_KEY` |
| `--gateway` rejected | Non-HTTPS URL | Use the AgentCore HTTPS MCP endpoint |

Full contract: `https://grant-approve.vercel.app/openapi.json`.

● Protected by Grant · Zero-custody consent infrastructure
