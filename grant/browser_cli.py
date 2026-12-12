from __future__ import annotations

import json
import os
import sys
import urllib.request
from pathlib import Path
from typing import Any

DEFAULT_URL = os.environ.get("GRANT_MCP_URL") or "https://grant-approve.vercel.app/api/mcp"


def _home() -> Path:
    return Path.home()


def _read_json(path: Path) -> dict[str, Any] | None:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def _write_json(path: Path, obj: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2) + "\n", encoding="utf-8")


def _detect_targets() -> list[dict[str, str]]:
    home = _home()
    targets = [
        {"name": "claude", "file": str(home / ".claude.json"), "kind": "json", "key": "mcpServers"},
        {"name": "cursor", "file": str(home / ".cursor" / "mcp.json"), "kind": "json", "key": "mcpServers"},
        {"name": "windsurf", "file": str(home / ".codeium" / "windsurf" / "mcp_config.json"), "kind": "json", "key": "mcpServers"},
        {"name": "openclaw", "file": str(home / ".openclaw" / "mcp.json"), "kind": "json", "key": "mcpServers"},
    ]
    codex_json = home / ".codex" / "mcp.json"
    codex_toml = home / ".codex" / "config.toml"
    if codex_json.exists() or not codex_toml.exists():
        targets.append({"name": "codex", "file": str(codex_json), "kind": "json", "key": "mcpServers"})
    else:
        targets.append({"name": "codex", "file": str(codex_toml), "kind": "toml", "key": "mcp_servers"})
    return targets


def _merge_json_target(target: dict[str, str], *, dry_run: bool) -> dict[str, Any]:
    path = Path(target["file"])
    existed = path.exists()
    obj = _read_json(path)
    if not isinstance(obj, dict):
        obj = {}
    key = target.get("key") or "mcpServers"
    servers = obj.get(key)
    if not isinstance(servers, dict):
        servers = {}
        obj[key] = servers
    if "grant" in servers:
        return {"target": target["name"], "file": str(path), "changed": False, "reason": "already_configured"}
    servers["grant"] = {"url": DEFAULT_URL}
    if not dry_run:
        _write_json(path, obj)
    return {"target": target["name"], "file": str(path), "changed": True, "created": not existed, "dryRun": dry_run}


def _merge_toml_target(target: dict[str, str], *, dry_run: bool) -> dict[str, Any]:
    path = Path(target["file"])
    existed = path.exists()
    text = ""
    try:
        text = path.read_text(encoding="utf-8")
    except Exception:
        text = ""
    if "[mcp_servers.grant]" in text or "[mcpServers.grant]" in text:
        return {"target": target["name"], "file": str(path), "changed": False, "reason": "already_configured"}
    block = f'\n[mcp_servers.grant]\nurl = "{DEFAULT_URL}"\n'
    next_text = (text.rstrip() + block) if text else block.lstrip()
    if not dry_run:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(next_text, encoding="utf-8")
    return {"target": target["name"], "file": str(path), "changed": True, "created": not existed, "dryRun": dry_run}


def install(*, dry_run: bool = False) -> dict[str, Any]:
    results = []
    for t in _detect_targets():
        try:
            if t.get("kind") == "toml":
                results.append(_merge_toml_target(t, dry_run=dry_run))
            else:
                results.append(_merge_json_target(t, dry_run=dry_run))
        except Exception as e:
            results.append({"target": t.get("name"), "file": t.get("file"), "changed": False, "error": str(e)})
    return {"ok": True, "command": "install", "dryRun": dry_run, "mcp_url": DEFAULT_URL, "results": results}


def _proxy_stdio() -> int:
    raw = sys.stdin.buffer.read()
    if not raw:
        return 0
    try:
        payload = json.loads(raw.decode("utf-8"))
    except Exception:
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}))
        return 0
    req = urllib.request.Request(DEFAULT_URL, data=json.dumps(payload).encode("utf-8"), headers={"Content-Type": "application/json", "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            body = resp.read()
    except Exception as e:
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": payload.get("id") if isinstance(payload, dict) else None, "error": {"code": -32000, "message": f"Proxy error: {e}"}}))
        return 0
    sys.stdout.buffer.write(body)
    return 0


def main(argv: list[str] | None = None) -> int:
    args = list(argv if argv is not None else sys.argv[1:])
    if not args:
        return _proxy_stdio()
    if args[0] == "install":
        dry_run = "--dry-run" in args[1:]
        print(json.dumps(install(dry_run=dry_run), indent=2))
        return 0
    if args[0] in {"-h", "--help", "help"}:
        print("grant-browser install [--dry-run]\npython -m grant.browser_cli   (stdio MCP proxy to Grant)")
        return 0
    print("Unknown command. Use install or run with no args for stdio proxy.", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
