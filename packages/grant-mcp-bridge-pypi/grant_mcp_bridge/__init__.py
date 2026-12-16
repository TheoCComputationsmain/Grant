import json
import os
import sys
import urllib.request

ENDPOINT = os.environ.get("GRANT_MCP_URL", "https://grant-approve.vercel.app/api/mcp")


def _post_json(body):
    data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        ENDPOINT,
        data=data,
        headers={"content-type": "application/json", "accept": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        raw = resp.read().decode("utf-8", errors="replace")
    try:
        return json.loads(raw)
    except Exception:
        return {"jsonrpc": "2.0", "id": body.get("id"), "error": {"code": -32000, "message": raw[:500]}}


def _write(msg):
    sys.stdout.write(json.dumps(msg, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except Exception:
            _write({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}})
            continue
        try:
            out = _post_json(msg)
            if isinstance(msg, dict) and "id" in msg:
                _write(out)
        except Exception as e:
            if isinstance(msg, dict) and "id" in msg:
                _write({"jsonrpc": "2.0", "id": msg.get("id"), "error": {"code": -32000, "message": str(e)}})


if __name__ == "__main__":
    main()
