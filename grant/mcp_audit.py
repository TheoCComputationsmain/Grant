"""Bounded, SSRF-safe live MCP endpoint audits for Grant's audit tool.

No database access, no gateway calls, no secret values. All network fetches are
performed against a DNS-validated IP with a hard deadline.
"""
from __future__ import annotations

import http.client
import ipaddress
import json
import socket
import ssl
import time
from typing import Any
from urllib.parse import urljoin, urlsplit

from grant import beacon

FREE_AUDITS_PER_DAY = 20
MAX_BATCH_URLS = 25
PAID_TIERS = frozenset({"topup", "listing", "plus", "pro", "enterprise"})
MAX_REDIRECTS = 3
AUDIT_TIMEOUT_SECONDS = 3.0
TOTAL_DEADLINE_SECONDS = 4.0
MAX_RESPONSE_BYTES = 256 * 1024

_REDIRECT_CODES = frozenset({301, 302, 303, 307, 308})
_BLOCKED_HOST_SUFFIXES = (".local", ".localhost", ".internal", ".home.arpa")
_JSONRPC_BODY = json.dumps(
    {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
    separators=(",", ":"),
).encode("utf-8")


class AuditInputError(ValueError):
    """Invalid caller input (safe to echo as a validation message)."""


class BlockedURLError(ValueError):
    """Target was rejected by the SSRF policy (safe to echo as a short reason)."""


def fingerprint(data: bytes) -> str:
    """Deterministic BLAKE3 fingerprint (BLAKE2b-256 fallback)."""
    return beacon.blake3_hex(data or b"")


def blocked_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Strict private/special-purpose address check."""
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_unspecified
        or ip.is_reserved
        or (ip.version == 6 and ip.is_site_local)
    )


def validate_and_resolve(url: str) -> tuple[str, list[str]]:
    """Require a public https URL and resolve it to only public IPs.

    Returns (normalized_url, sorted_public_ips). Raises BlockedURLError before
    any socket connection is opened when the target is not safe.
    """
    raw = str(url or "").strip()
    if not raw:
        raise AuditInputError("url is required.")
    parts = urlsplit(raw)
    if parts.scheme != "https":
        raise AuditInputError("url must use https://.")
    host = (parts.hostname or "").lower().strip().strip("[]")
    if not host:
        raise AuditInputError("url must include a hostname.")
    if parts.username or parts.password:
        raise BlockedURLError("Credentials in URL are not allowed.")
    host_key = host.rstrip(".")
    if host_key in {"localhost", "metadata", "metadata.google.internal"} or host_key.endswith(_BLOCKED_HOST_SUFFIXES):
        raise BlockedURLError("Local/internal hostnames are not allowed.")

    try:
        port = int(parts.port or 443)
    except Exception as exc:
        raise AuditInputError("url has an invalid port.") from exc
    if port < 1 or port > 65535:
        raise AuditInputError("url has an invalid port.")

    try:
        literal = ipaddress.ip_address(host_key)
    except ValueError:
        literal = None
    if literal is not None:
        if blocked_ip(literal):
            raise BlockedURLError("Private, loopback, link-local, multicast, or reserved IPs are blocked.")
        return raw, [str(literal)]

    try:
        infos = socket.getaddrinfo(host_key, port, type=socket.SOCK_STREAM)
    except Exception as exc:
        raise BlockedURLError("Could not resolve the target hostname.") from exc
    if not infos:
        raise BlockedURLError("Could not resolve the target hostname.")

    ips: set[str] = set()
    for info in infos:
        try:
            ip = ipaddress.ip_address(str(info[4][0]))
        except Exception:
            raise BlockedURLError("Invalid DNS answer.")
        if blocked_ip(ip):
            raise BlockedURLError("DNS resolved to a blocked address.")
        ips.add(str(ip))
    if not ips:
        raise BlockedURLError("Could not resolve the target hostname.")
    return raw, sorted(ips)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection pinned to a validated IP while preserving SNI/Host."""

    def __init__(self, ip: str, port: int, *, server_hostname: str, context: ssl.SSLContext, timeout: float):
        super().__init__(ip, port, timeout=timeout)
        self._audit_server_hostname = server_hostname
        self._audit_context = context

    def connect(self) -> None:
        plain = socket.create_connection((self.host, self.port), self.timeout, self.source_address)
        self.sock = self._audit_context.wrap_socket(plain, server_hostname=self._audit_server_hostname)


def fetch_once(url: str, resolved_ip: str, timeout: float, body: bytes, headers: dict[str, str]) -> dict[str, Any]:
    """Perform one bounded HTTPS request to a previously validated IP.

    Pinned-IP TLS connections prevent DNS rebinding between validation and
    fetch. Redirects are returned, never followed here.
    """
    parts = urlsplit(url)
    host = (parts.hostname or "").lower().strip().strip("[]")
    port = int(parts.port or 443)
    path = parts.path or "/"
    if parts.query:
        path = path + "?" + parts.query
    display_host = f"[{host}]" if ":" in host else host
    if port != 443:
        display_host = f"{display_host}:{port}"
    req_headers = {
        "Host": display_host,
        "Accept": "application/json, text/plain;q=0.8, */*;q=0.5",
        "User-Agent": "Grant-Endpoint-Audit/1.0",
        "Connection": "close",
        **headers,
    }
    conn = _PinnedHTTPSConnection(
        resolved_ip,
        port,
        server_hostname=host,
        context=ssl.create_default_context(),
        timeout=max(0.1, min(float(timeout), AUDIT_TIMEOUT_SECONDS)),
    )
    try:
        method = "POST" if body else "GET"
        conn.request(method, path, body=body or None, headers=req_headers)
        resp = conn.getresponse()
        raw = resp.read(MAX_RESPONSE_BYTES + 1)
        tls = ""
        try:
            tls = str(resp.fp.raw._sock.version() or "")  # type: ignore[attr-defined]
        except Exception:
            tls = ""
        hdrs: dict[str, str] = {}
        for key, value in resp.getheaders():
            hdrs[str(key).lower()] = str(value)
        return {
            "status": int(resp.status),
            "headers": hdrs,
            "body": raw[:MAX_RESPONSE_BYTES],
            "truncated": len(raw) > MAX_RESPONSE_BYTES,
            "tls": tls or "enabled",
            "error": "",
        }
    except Exception as exc:
        return {
            "status": 0,
            "headers": {},
            "body": b"",
            "truncated": False,
            "tls": "failed",
            "error": type(exc).__name__,
        }
    finally:
        try:
            conn.close()
        except Exception:
            pass


def _header_warnings(headers: dict[str, str]) -> list[str]:
    warnings: list[str] = []
    for key, value in (headers or {}).items():
        for name, item in ((key, str(key)), (value, str(value))):
            if any(ord(ch) < 32 or ord(ch) == 127 for ch in item):
                warnings.append(f"Suspicious control character in {name}.")
                break
    if not str((headers or {}).get("content-type", "")):
        warnings.append("No Content-Type header returned.")
    return warnings[:5]


def audit_url(url: str, *, timeout: float = AUDIT_TIMEOUT_SECONDS) -> dict[str, Any]:
    """Run one bounded tools/list audit, validating every redirect hop."""
    deadline = time.monotonic() + TOTAL_DEADLINE_SECONDS
    requested = str(url or "").strip()
    current = requested
    redirects: list[dict[str, str]] = []
    warnings: list[str] = []
    ips: list[str] = []
    status = 0
    headers: dict[str, str] = {}
    body = b""
    tls = ""
    transport_error = ""
    truncated = False

    for _ in range(MAX_REDIRECTS + 1):
        current, ips = validate_and_resolve(current)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Audit deadline exceeded.")
        result = fetch_once(
            current,
            ips[0],
            min(float(timeout), remaining),
            _JSONRPC_BODY,
            {"Content-Type": "application/json"},
        )
        status = int(result.get("status") or 0)
        headers = dict(result.get("headers") or {})
        body = bytes(result.get("body") or b"")
        truncated = bool(result.get("truncated"))
        tls = str(result.get("tls") or "enabled")
        transport_error = str(result.get("error") or "")
        if transport_error:
            warnings.append(f"Transport error: {transport_error}.")
        location = str(headers.get("location") or "").strip()
        if status in _REDIRECT_CODES and location:
            target = urljoin(current, location)
            redirects.append({"status": str(status), "from": current, "to": target})
            current = target
            continue
        break
    else:
        warnings.append("Redirect limit reached.")

    if redirects:
        warnings.append(f"Followed {len(redirects)} redirect(s); revalidated each hop.")
    warnings.extend(_header_warnings(headers))

    reachable = False
    tool_count: int | None = None
    parse_error = ""
    try:
        payload = json.loads(body.decode("utf-8", "replace"))
        tools = None
        if isinstance(payload, dict):
            result_obj = payload.get("result")
            if isinstance(result_obj, dict) and isinstance(result_obj.get("tools"), list):
                tools = result_obj["tools"]
            elif isinstance(payload.get("tools"), list):
                tools = payload["tools"]
        if tools is not None:
            reachable = True
            tool_count = len(tools)
        else:
            parse_error = "Response did not contain a JSON-RPC tools/list array."
    except Exception:
        parse_error = "Response was not valid JSON."

    schema: dict[str, Any]
    if reachable:
        schema = {"jsonrpc": "2.0", "method": "tools/list", "tools": tool_count or 0}
    else:
        try:
            decoded = json.loads(body.decode("utf-8", "replace"))
            schema = {"type": "json", "keys": sorted(list(decoded.keys()))[:50] if isinstance(decoded, dict) else ["array"]}
        except Exception:
            schema = {"type": "non-json", "status": status}
    digest = fingerprint(json.dumps(schema, sort_keys=True, separators=(",", ":")).encode("utf-8"))

    return {
        "url": current,
        "requested_url": requested,
        "ok": 200 <= status < 400,
        "status": status,
        "https": True,
        "tls": tls,
        "transport_error": transport_error or None,
        "resolved_ips": ips,
        "latency_ms": 0,  # filled by the caller from wall-clock timing
        "redirects": redirects,
        "jsonrpc_tools_list": {
            "reachable": reachable,
            "tool_count": tool_count,
            "error": parse_error or None,
        },
        "warnings": warnings,
        "schema_fingerprint": {"alg": "blake3", "value": digest, "of": "response_schema"},
        "body_truncated": truncated,
    }
