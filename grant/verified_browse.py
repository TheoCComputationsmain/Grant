"""SSRF-hardened verified web browsing for Grant (RFC 9421 / Web Bot Auth).

Fetches external pages while carrying Grant-signed Web Bot Auth credentials.
Blocks private/loopback/link-local/reserved targets, non-http(s), redirect-to-private
revalidation, oversized responses, and slow timeouts.
"""
from __future__ import annotations

import ipaddress
import socket
import time
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx

from grant import beacon

MAX_BYTES = 2 * 1024 * 1024  # 2MB
TIMEOUT_SECONDS = 10
MAX_REDIRECTS = 5
USER_AGENT = "GrantVerifiedBrowser/6.0 (+https://grant-approve.vercel.app)"

_BLOCKED_NETS = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),  # link-local
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("::ffff:0:0/96"),
    ipaddress.ip_network("2001:db8::/32"),
]


def _is_blocked_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except Exception:
        return True
    if addr.is_loopback or addr.is_link_local or addr.is_private or addr.is_reserved or addr.is_multicast or addr.is_unspecified:
        return True
    # map IPv4-mapped IPv6
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        return _is_blocked_ip(str(addr.ipv4_mapped))
    return any(addr in net for net in _BLOCKED_NETS)


def _resolve_and_validate_host(hostname: str) -> list[str]:
    host = (hostname or "").strip().lower().strip(".")
    if not host:
        raise ValueError("missing_host")
    if host in {"localhost", "localhost.localdomain"}:
        raise ValueError("blocked_host")
    # literal IP
    try:
        ipaddress.ip_address(host)
        ips = [host]
    except Exception:
        try:
            infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
        except Exception as e:
            raise ValueError(f"dns_resolution_failed:{e}") from e
        ips = []
        for info in infos:
            sockaddr = info[4]
            ip = str(sockaddr[0])
            if ip not in ips:
                ips.append(ip)
    if not ips:
        raise ValueError("dns_resolution_failed")
    for ip in ips:
        if _is_blocked_ip(ip):
            raise ValueError("blocked_private_or_reserved_ip")
    return ips


def _validate_url(raw: str) -> str:
    u = str(raw or "").strip()
    parts = urlsplit(u)
    scheme = (parts.scheme or "").lower()
    if scheme not in {"http", "https"}:
        raise ValueError("unsupported_scheme")
    if not parts.netloc:
        raise ValueError("missing_host")
    if parts.username or parts.password:
        raise ValueError("userinfo_not_allowed")
    hostname = parts.hostname or ""
    _resolve_and_validate_host(hostname)
    # normalize
    path = parts.path or "/"
    rebuilt = f"{scheme}://{parts.netloc}{path}"
    if parts.query:
        rebuilt += f"?{parts.query}"
    return rebuilt


def _signed_bot_auth_headers(url: str, method: str = "GET") -> dict[str, str]:
    # Best-effort RFC 9421-style headers. Uses Grant root key if available via protocol_v6.
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "text/html,application/json;q=0.9,*/*;q=0.8",
        "Signature-Agent": "https://grant-approve.vercel.app",
        "X-Grant-KYA": "status=verified-browse;tier=0;mint=https://grant-approve.vercel.app",
    }
    try:
        from grant import protocol_v6 as _v6
        key = _v6._v6_root_key()
        parts = urlsplit(url)
        authority = parts.netloc
        path = parts.path or "/"
        query = parts.query or ""
        created = int(time.time())
        nonce = beacon.b64url_encode(__import__("os").urandom(16))
        # Minimal signature input for web bot auth style (covered components)
        covered = f'"@method" "@authority" "@path" "@query" "signature-agent"'
        sig_input = f"sig1=({covered});created={created};expires={created+120};keyid=\"{_v6.ROOT_KID}\";alg=\"ed25519\";nonce=\"{nonce}\""
        base_lines = [
            f'"@method": {method.upper()}',
            f'"@authority": {authority}',
            f'"@path": {path}',
            f'"@query": ?{query}' if query else '"@query": ?',
            f'"signature-agent": https://grant-approve.vercel.app',
            f'"@signature-params": {sig_input.split("=",1)[1]}',
        ]
        msg = "\n".join(base_lines).encode("utf-8")
        sig = beacon.b64url_encode(key.sign(msg))
        headers["Signature-Input"] = sig_input
        headers["Signature"] = f"sig1=:{sig}:"
    except Exception:
        # still send identity headers; unsigned mode
        pass
    return headers


async def verified_fetch(url: str, *, method: str = "GET", headers: dict[str, str] | None = None, body: bytes | None = None) -> dict[str, Any]:
    method = (method or "GET").upper()
    if method not in {"GET", "HEAD"}:
        raise ValueError("method_not_allowed")
    current = _validate_url(url)
    redirects: list[str] = []
    async with httpx.AsyncClient(follow_redirects=False, timeout=TIMEOUT_SECONDS, headers={"User-Agent": USER_AGENT}) as client:
        for _ in range(MAX_REDIRECTS + 1):
            req_headers = _signed_bot_auth_headers(current, method=method)
            if headers:
                for k, v in headers.items():
                    lk = k.lower()
                    if lk in {"host", "content-length", "transfer-encoding"}:
                        continue
                    req_headers[k] = str(v)[:500]
            resp = await client.request(method, current, headers=req_headers, content=body)
            if resp.status_code in {301, 302, 303, 307, 308}:
                loc = resp.headers.get("location")
                if not loc:
                    break
                nxt = urljoin(current, loc)
                # re-validate redirect target (blocks redirect-to-private)
                current = _validate_url(nxt)
                redirects.append(current)
                continue
            content = resp.content or b""
            truncated = False
            if len(content) > MAX_BYTES:
                content = content[:MAX_BYTES]
                truncated = True
            ct = str(resp.headers.get("content-type") or "")
            text = None
            if "text" in ct or "json" in ct or "xml" in ct or ct == "":
                try:
                    text = content.decode(resp.encoding or "utf-8", errors="replace")
                except Exception:
                    text = None
            return {
                "ok": True,
                "url": current,
                "status_code": resp.status_code,
                "headers": {k: v for k, v in resp.headers.items() if k.lower() in {"content-type", "content-length", "server", "date", "cache-control", "x-robots-tag"}},
                "content_type": ct,
                "body_bytes": len(content),
                "truncated": truncated,
                "redirects": redirects,
                "text": text,
                "web_bot_auth": {
                    "signature_agent": "https://grant-approve.vercel.app",
                    "signed": "Signature" in _signed_bot_auth_headers(current, method=method),
                },
            }
    raise ValueError("too_many_redirects")
