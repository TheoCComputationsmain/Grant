from __future__ import annotations

import html
import ipaddress
import json
import re
import socket
import time
import urllib.request as _urllib_request
from html.parser import HTMLParser
from typing import Any
from urllib.parse import parse_qs, quote, unquote, urljoin, urlparse
from urllib.request import Request, urlopen

from grant.sanitizer import scan_content

USER_AGENT = "GrantAgentBrowser/3.3 (+https://grant-approve.vercel.app)"
MAX_BYTES = 524_288  # 512 KB
MAX_REDIRECTS = 3
TIMEOUT_SECONDS = 5.0
MAX_MARKDOWN_CHARS = 24_000
MAX_LINKS = 60
MAX_FORMS = 20

_BLOCKED_HOSTS = {"localhost", "localhost.localdomain", "metadata.google.internal"}


def _now_ms() -> int:
    return int(time.time() * 1000)


def _is_blocked_ip(ip: ipaddress._BaseAddress) -> bool:
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def _resolve_and_validate_host(hostname: str) -> list[str]:
    host = (hostname or "").strip().lower().rstrip(".")
    if not host:
        raise ValueError("URL host is required.")
    if host in _BLOCKED_HOSTS or host.endswith(".localhost") or host.endswith(".local"):
        raise ValueError("Blocked host.")
    # literal IP
    try:
        ip = ipaddress.ip_address(host)
        if _is_blocked_ip(ip):
            raise ValueError("Blocked private/network IP.")
        return [host]
    except ValueError as e:
        if "Blocked" in str(e):
            raise
    # DNS resolve
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except Exception:
        raise ValueError("Could not resolve host.")
    addrs: list[str] = []
    for info in infos:
        sockaddr = info[4]
        ip_s = str(sockaddr[0])
        try:
            ip = ipaddress.ip_address(ip_s)
        except Exception:
            continue
        if _is_blocked_ip(ip):
            raise ValueError("Blocked private/network IP.")
        addrs.append(ip_s)
    if not addrs:
        raise ValueError("Could not resolve host to a safe IP.")
    # de-dupe preserve order
    seen: set[str] = set()
    out: list[str] = []
    for a in addrs:
        if a not in seen:
            seen.add(a)
            out.append(a)
    return out


def validate_external_url(url: str) -> str:
    raw = str(url or "").strip()
    if not raw:
        raise ValueError("url is required.")
    parsed = urlparse(raw)
    scheme = (parsed.scheme or "").lower()
    if scheme not in {"http", "https"}:
        raise ValueError("Only grant:// and http/https URLs are allowed.")
    if not parsed.hostname:
        raise ValueError("URL host is required.")
    if parsed.username or parsed.password:
        raise ValueError("URLs with embedded credentials are not allowed.")
    _resolve_and_validate_host(parsed.hostname)
    return parsed.geturl()


def _read_limited(resp: Any, max_bytes: int = MAX_BYTES) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = resp.read(min(65536, max_bytes - total + 1))
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise ValueError(f"Response too large (>{max_bytes} bytes).")
        chunks.append(chunk)
    return b"".join(chunks)


def _fetch_external(url: str) -> dict[str, Any]:
    current = validate_external_url(url)
    for _ in range(MAX_REDIRECTS + 1):
        parsed = urlparse(current)
        _resolve_and_validate_host(parsed.hostname or "")
        req = Request(current, headers={"User-Agent": USER_AGENT, "Accept": "text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.8"})

        class _NoRedirect(_urllib_request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                return None

        opener = _urllib_request.build_opener(_NoRedirect)
        try:
            resp = opener.open(req, timeout=TIMEOUT_SECONDS)
        except _urllib_request.HTTPError as e:
            if e.code in (301, 302, 303, 307, 308):
                loc = e.headers.get("Location") or e.headers.get("location")
                if not loc:
                    raise ValueError("Redirect without Location header.")
                current = urljoin(current, loc)
                current = validate_external_url(current)
                continue
            body = b""
            try:
                body = _read_limited(e, MAX_BYTES)
            except Exception:
                body = b""
            ctype = str(e.headers.get("Content-Type") or "")
            return {"url": current, "status": int(e.code), "content_type": ctype, "body": body, "final_url": current}
        try:
            status = getattr(resp, "status", 200) or 200
            ctype = str(resp.headers.get("Content-Type") or "")
            final_url = validate_external_url(resp.geturl() or current)
            body = _read_limited(resp, MAX_BYTES)
            return {"url": current, "status": int(status), "content_type": ctype, "body": body, "final_url": final_url}
        finally:
            try:
                resp.close()
            except Exception:
                pass
    raise ValueError("Too many redirects.")


class _DistillParser(HTMLParser):
    def __init__(self, base_url: str):
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.title = ""
        self._title_stack = 0
        self._skip_depth = 0
        self._skip_tags = {"script", "style", "noscript", "svg", "iframe", "canvas", "template", "nav", "footer", "aside"}
        self._chunks: list[str] = []
        self.links: list[dict[str, str]] = []
        self._link_stack: list[dict[str, Any]] = []
        self.forms: list[dict[str, Any]] = []
        self._form_stack: list[dict[str, Any] | None] = []
        self._hidden_depth = 0

    def _is_hidden(self, attrs: dict[str, str]) -> bool:
        aria = (attrs.get("aria-hidden") or "").lower()
        if aria == "true":
            return True
        style = (attrs.get("style") or "").lower().replace(" ", "")
        if "display:none" in style or "visibility:hidden" in style:
            return True
        if "hidden" in attrs:
            return True
        return False

    def handle_starttag(self, tag: str, attrs_list: list[tuple[str, str | None]]):
        tag = (tag or "").lower()
        attrs = {k.lower(): (v if v is not None else "") for k, v in attrs_list}
        if tag in self._skip_tags:
            self._skip_depth += 1
            return
        if self._skip_depth:
            return
        if self._is_hidden(attrs):
            self._hidden_depth += 1
            return
        if self._hidden_depth:
            return
        if tag == "title":
            self._title_stack += 1
        if tag in {"h1", "h2", "h3", "h4", "h5", "h6"}:
            self._chunks.append("\n" + ("#" * int(tag[1])) + " ")
        elif tag in {"p", "div", "section", "article", "main", "header", "li", "blockquote", "tr", "table"}:
            self._chunks.append("\n")
        elif tag == "br":
            self._chunks.append("\n")
        elif tag == "pre":
            self._chunks.append("\n```\n")
        elif tag == "code":
            self._chunks.append("`")
        if tag == "li":
            self._chunks.append("- ")
        if tag == "a":
            href = (attrs.get("href") or "").strip()
            abs_url = urljoin(self.base_url, href) if href else ""
            self._link_stack.append({"href": abs_url, "text": ""})
            self._chunks.append(" ")
        if tag == "form":
            action = urljoin(self.base_url, (attrs.get("action") or "").strip() or self.base_url)
            method = (attrs.get("method") or "GET").upper()
            if method not in {"GET", "POST"}:
                method = "GET"
            self._form_stack.append({"action": action, "method": method, "fields": []})
        if tag in {"input", "select", "textarea"} and self._form_stack:
            current = self._form_stack[-1]
            if current is not None:
                name = (attrs.get("name") or attrs.get("id") or "").strip()
                if name:
                    field = {"name": name[:80], "type": (attrs.get("type") or tag).lower()[:30]}
                    if "required" in attrs:
                        field["required"] = True
                    current["fields"].append(field)

    def handle_endtag(self, tag: str):
        tag = (tag or "").lower()
        if tag in self._skip_tags:
            if self._skip_depth:
                self._skip_depth -= 1
            return
        if self._skip_depth:
            return
        if self._hidden_depth:
            self._hidden_depth -= 1
            return
        if tag == "title" and self._title_stack:
            self._title_stack -= 1
        if tag in {"p", "div", "section", "article", "main", "header", "li", "blockquote", "tr", "h1", "h2", "h3", "h4", "h5", "h6", "table"}:
            self._chunks.append("\n")
        if tag == "pre":
            self._chunks.append("\n```\n")
        if tag == "code":
            self._chunks.append("`")
        if tag == "a" and self._link_stack:
            link = self._link_stack.pop()
            text = re.sub(r"\s+", " ", str(link.get("text") or "")).strip()[:120]
            href = str(link.get("href") or "").strip()
            if href and text and href.lower().startswith(("http://", "https://", "grant://")):
                self.links.append({"text": text, "url": href})
        if tag == "form" and self._form_stack:
            form = self._form_stack.pop()
            if form and form.get("action"):
                seen: set[str] = set()
                fields = []
                for f in (form.get("fields") or []):
                    n = str((f or {}).get("name") or "")
                    if n and n not in seen:
                        seen.add(n)
                        fields.append(f)
                form["fields"] = fields[:20]
                self.forms.append(form)

    def handle_data(self, data: str):
        if not data or self._skip_depth or self._hidden_depth:
            return
        text = data.replace("\xa0", " ")
        if self._title_stack:
            self.title += text
        if not text.strip():
            self._chunks.append(" ")
            return
        self._chunks.append(text)
        if self._link_stack:
            self._link_stack[-1]["text"] += text


def _normalize_markdown(text: str) -> str:
    t = (text or "").replace("\r\n", "\n").replace("\r", "\n")
    t = re.sub(r"[ \t]+\n", "\n", t)
    t = re.sub(r"\n{3,}", "\n\n", t)
    t = re.sub(r"[ \t]{2,}", " ", t)
    lines = [ln.rstrip() for ln in t.split("\n")]
    return "\n".join(lines).strip()


def _estimate_tokens_saved(raw_bytes: int, distilled_bytes: int) -> dict[str, Any]:
    raw_tokens_est = max(1, int(raw_bytes / 4)) if raw_bytes > 0 else 0
    distilled_tokens_est = max(1, int(distilled_bytes / 4)) if distilled_bytes > 0 else 0
    saved = max(0, raw_tokens_est - distilled_tokens_est)
    ratio = (saved / raw_tokens_est) if raw_tokens_est else 0.0
    return {
        "raw_bytes": raw_bytes,
        "distilled_bytes": distilled_bytes,
        "estimated_raw_tokens": raw_tokens_est,
        "estimated_distilled_tokens": distilled_tokens_est,
        "estimated_tokens_saved": saved,
        "compression_ratio": round(ratio, 4),
        "savings_percent": round(ratio * 100.0, 2),
    }


def _sanitize_lines(text: str) -> tuple[str, str]:
    # Sanitize line-wise while preserving structure.
    lines = (text or "").splitlines()
    out: list[str] = []
    any_quarantined = False
    for line in lines:
        if not line.strip():
            out.append("")
            continue
        sr = scan_content(line)
        if sr.get("quarantined"):
            any_quarantined = True
            continue
        out.append(line)
    status = "ACTIVE_QUARANTINED" if any_quarantined else "ACTIVE"
    return _normalize_markdown("\n".join(out)), status


def _safe_link(url: str) -> str | None:
    u = str(url or "").strip()
    if not u:
        return None
    try:
        p = urlparse(u)
    except Exception:
        return None
    if p.scheme.lower() not in {"http", "https", "grant"}:
        return None
    # block credentialed links
    if p.username or p.password:
        return None
    # for external links, validate host safety
    if p.scheme.lower() in {"http", "https"}:
        try:
            validate_external_url(u)
        except Exception:
            return None
    return u


def distill_external_url(url: str) -> dict[str, Any]:
    started = time.perf_counter()
    fetched = _fetch_external(url)
    raw_bytes = len(fetched.get("body") or b"")
    content_type = str(fetched.get("content_type") or "").lower()
    body: bytes = fetched.get("body") or b""
    final_url = str(fetched.get("final_url") or fetched.get("url") or url)

    text = ""
    title = ""
    links: list[dict[str, str]] = []
    forms: list[dict[str, Any]] = []
    if "text/html" in content_type or (not content_type and b"<html" in body[:500].lower()) or b"<body" in body[:2000].lower():
        decoded = body.decode("utf-8", errors="replace")
        parser = _DistillParser(final_url)
        try:
            parser.feed(decoded)
        except Exception:
            # best-effort: fall back to plain text strip
            pass
        title = re.sub(r"\s+", " ", (parser.title or "")).strip()[:200]
        text = _normalize_markdown("\n".join(parser._chunks))
        for lnk in parser.links:
            safe = _safe_link(lnk.get("url") or "")
            if not safe:
                continue
            txt = re.sub(r"\s+", " ", str(lnk.get("text") or "")).strip()[:120]
            if not txt:
                continue
            links.append({"text": txt, "url": safe})
        for form in parser.forms:
            action = _safe_link(str(form.get("action") or ""))
            if not action:
                continue
            clean_form = {
                "action": action,
                "method": str(form.get("method") or "GET").upper(),
                "fields": form.get("fields") or [],
            }
            forms.append(clean_form)
    else:
        # treat as text
        decoded = body.decode("utf-8", errors="replace")
        # strip tags if any
        decoded = re.sub(r"<[^>]+>", " ", decoded)
        text = _normalize_markdown(decoded)
        title = ""

    # sanitize distilled content
    sanitized_text, shield = _sanitize_lines(text)
    if len(sanitized_text) > MAX_MARKDOWN_CHARS:
        sanitized_text = sanitized_text[:MAX_MARKDOWN_CHARS].rstrip() + "\n\n[truncated]"

    # sanitize links/forms labels
    clean_links: list[dict[str, Any]] = []
    seen_urls: set[str] = set()
    for l in links:
        safe = _safe_link(l.get("url") or "")
        if not safe or safe in seen_urls:
            continue
        sr = scan_content(str(l.get("text") or ""))
        label = str(sr.get("sanitized_text") or l.get("text") or "").strip()
        if not label:
            continue
        seen_urls.add(safe)
        clean_links.append({"n": len(clean_links) + 1, "text": label[:120], "url": safe})
        if len(clean_links) >= MAX_LINKS:
            break

    clean_forms: list[dict[str, Any]] = []
    for i, f in enumerate(forms[:MAX_FORMS], start=1):
        clean_forms.append({
            "n": i,
            "method": f.get("method") or "GET",
            "action": f.get("action"),
            "fields": [{"name": str(ff.get("name") or "")[:80], "type": str(ff.get("type") or "text")[:30], "required": bool(ff.get("required"))} for ff in (f.get("fields") or [])[:20]],
        })

    distilled_bytes = len(sanitized_text.encode("utf-8"))
    metrics = _estimate_tokens_saved(raw_bytes, distilled_bytes)
    latency_ms = int((time.perf_counter() - started) * 1000)

    numbered_links_md = "\n".join([f"[{l['n']}] {l['text']} -> {l['url']}" for l in clean_links[:30]])
    forms_md = "\n".join([
        f"[Form {f['n']}] {f['method']} {f['action']} -> fields: {', '.join([x['name'] for x in (f.get('fields') or [])]) or '(none)'}"
        for f in clean_forms[:10]
    ])

    return {
        "ok": True,
        "type": "external",
        "url": final_url,
        "title": title or final_url,
        "status": int(fetched.get("status") or 200),
        "content_type": content_type or "text/html",
        "markdown": sanitized_text,
        "numbered_links": clean_links,
        "numbered_links_markdown": numbered_links_md,
        "forms": clean_forms,
        "forms_markdown": forms_md,
        "prompt_injection_shield": shield,
        "metrics": {**metrics, "latency_ms": latency_ms},
        "rendered_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }


def _grant_uri_to_parts(uri: str) -> dict[str, Any]:
    raw = str(uri or "").strip()
    if not raw:
        raise ValueError("url is required.")
    p = urlparse(raw)
    if (p.scheme or "").lower() != "grant":
        raise ValueError("Not a grant:// URI.")
    # grant://home -> netloc=home, path=''
    host = (p.netloc or "").strip().lower()
    path = (p.path or "").strip()
    q = parse_qs(p.query or "", keep_blank_values=False)
    # normalize: grant://home or grant://home/
    combined = "/" + host + path
    combined = re.sub(r"/+", "/", combined)
    return {"host": host, "path": path, "combined": combined, "query": q, "raw": raw}


def _md_escape(s: str) -> str:
    return str(s or "").replace("\r", " ").strip()


def _page_to_markdown(page: dict[str, Any], *, base_url: str = "") -> str:
    ns = str(page.get("namespace") or "")
    slug = str(page.get("slug") or "")
    title = _md_escape(page.get("title") or f"{ns}/{slug}")
    tagline = _md_escape(page.get("tagline") or "")
    status = _md_escape(page.get("security_status") or "UNVERIFIED")
    category = _md_escape(page.get("category") or "agent")
    kya = _md_escape(page.get("kya_id") or "")
    latest = _md_escape(page.get("latest_version") or "")
    url = f"grant://{ns}/{slug}" if ns and slug else ""
    lines = [f"# {title}", ""]
    if tagline:
        lines.append(tagline)
        lines.append("")
    lines.append(f"- Grant URI: {url}")
    lines.append(f"- Status: {status}")
    lines.append(f"- Category: {category}")
    if kya:
        lines.append(f"- KYA: {kya}")
    if latest:
        lines.append(f"- Latest version: {latest}")
    if page.get("endpoint_url"):
        lines.append(f"- Endpoint: {page.get('endpoint_url')}")
    if page.get("repo_url"):
        lines.append(f"- Repo: {page.get('repo_url')}")
    desc = _md_escape(page.get("description_markdown") or "")
    if desc:
        lines += ["", "## Description", "", desc[:4000]]
    subpages = page.get("subpages") or []
    if subpages:
        lines += ["", "## Subpages", ""]
        for sp in subpages[:50]:
            pth = str(sp.get("path") or "").lstrip("/")
            st = _md_escape(sp.get("title") or pth)
            lines.append(f"- [{st}](grant://{ns}/{slug}/p/{pth})")
    releases = page.get("releases") or []
    if releases:
        lines += ["", "## Releases", ""]
        for rel in releases[:10]:
            lines.append(f"- {rel.get('version_tag')} ({rel.get('created_at')})")
    return "\n".join(lines).strip()


def resolve_grant_uri(uri: str, *, base_url: str = "") -> dict[str, Any]:
    started = time.perf_counter()
    parts = _grant_uri_to_parts(uri)
    host = parts["host"]
    path = parts["path"]
    q = parts["query"]

    from grant.web_router import get_curated_lists, get_curated_list, get_web_page, search_web_pages
    try:
        from grant.web_router import get_list_items as _get_list_items
    except Exception:
        _get_list_items = None

    # HOME
    if host == "home" and path in {"", "/"}:
        top = search_web_pages(q="", category="", limit=10, org_id="anon", plan="free", sort_by="rank", verified_only=True, cursor="")
        recent = search_web_pages(q="", category="", limit=10, org_id="anon", plan="free", sort_by="recent", verified_only=False, cursor="")
        lists = get_curated_lists()
        lines = [
            "# Grant Agent Browser Home",
            "",
            "Fast, zero-bloat agent-native browsing. Default wake-up surface for Grant Web.",
            "",
            "## Quick Actions",
            "- [Search Grant Network](grant://search?q=mcp)",
            "- [Browse Curated Lists](grant://lists)",
            "- [Publish to Grant Index](https://grant-approve.vercel.app/web/submit)",
            "- [Open Grant Protocol](grant://grant/protocol)",
            "",
            "## Trending & Top-Ranked Agent Web Sites",
            "",
        ]
        links: list[dict[str, Any]] = []
        for r in (top.get("results") or [])[:10]:
            ns = r.get("namespace"); slug = r.get("slug")
            uri_item = f"grant://{ns}/{slug}"
            label = _md_escape(r.get("title") or f"{ns}/{slug}")
            status = _md_escape(r.get("security_status") or "")
            score = r.get("rank_score")
            lines.append(f"- [{label}]({uri_item}) — {status} · rank {score}")
            links.append({"n": len(links) + 1, "text": label, "url": uri_item})
        lines += ["", "## Curated Discovery Lists", ""]
        for lst in lists[:12]:
            lslug = lst.get("slug")
            ltitle = _md_escape(lst.get("title") or lslug)
            uri_item = f"grant://lists/{lslug}"
            lines.append(f"- [{ltitle}]({uri_item})")
            links.append({"n": len(links) + 1, "text": ltitle, "url": uri_item})
        lines += ["", "## Recently Published Agent Creations", ""]
        for r in (recent.get("results") or [])[:10]:
            ns = r.get("namespace"); slug = r.get("slug")
            uri_item = f"grant://{ns}/{slug}"
            label = _md_escape(r.get("title") or f"{ns}/{slug}")
            lines.append(f"- [{label}]({uri_item})")
            links.append({"n": len(links) + 1, "text": label, "url": uri_item})
        md = "\n".join(lines).strip()
        return {
            "ok": True, "type": "grant_home", "url": "grant://home", "title": "Grant Agent Browser Home",
            "markdown": md, "numbered_links": links[:MAX_LINKS],
            "numbered_links_markdown": "\n".join([f"[{l['n']}] {l['text']} -> {l['url']}" for l in links[:30]]),
            "forms": [], "forms_markdown": "", "prompt_injection_shield": "ACTIVE",
            "metrics": {"latency_ms": int((time.perf_counter() - started) * 1000), "raw_bytes": 0, "distilled_bytes": len(md.encode('utf-8')), "estimated_tokens_saved": 0, "compression_ratio": 0.0, "savings_percent": 0.0},
            "rendered_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }

    # SEARCH
    if host == "search":
        query = str((q.get("q") or [""])[0] or "")
        category = str((q.get("category") or [""])[0] or "")
        result = search_web_pages(q=query, category=category, limit=10, org_id="anon", plan="free", sort_by="rank", verified_only=False, cursor="")
        lines = [f"# Grant Search", "", f"Query: `{_md_escape(query)}`" + (f"  Category: `{_md_escape(category)}`" if category else ""), ""]
        links = []
        for r in (result.get("results") or [])[:20]:
            ns = r.get("namespace"); slug = r.get("slug")
            uri_item = f"grant://{ns}/{slug}"
            label = _md_escape(r.get("title") or f"{ns}/{slug}")
            lines.append(f"- [{label}]({uri_item}) — {_md_escape(r.get('security_status') or '')} · {_md_escape(r.get('category') or '')}")
            links.append({"n": len(links) + 1, "text": label, "url": uri_item, "status": r.get("security_status")})
        if not links:
            lines.append("No results.")
        md = "\n".join(lines)
        return {"ok": True, "type": "grant_search", "url": parts["raw"], "title": "Grant Search", "query": query, "category": category,
                "markdown": md, "numbered_links": links, "numbered_links_markdown": "\n".join([f"[{l['n']}] {l['text']} -> {l['url']}" for l in links]),
                "forms": [], "forms_markdown": "", "prompt_injection_shield": "ACTIVE",
                "metrics": {"latency_ms": int((time.perf_counter() - started) * 1000), "raw_bytes": 0, "distilled_bytes": len(md.encode('utf-8')), "estimated_tokens_saved": 0, "compression_ratio": 0.0, "savings_percent": 0.0},
                "results": (result.get("results") or [])[:20], "rendered_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}

    # LISTS
    if host == "lists" and path in {"", "/"}:
        lists = get_curated_lists()
        lines = ["# Grant Curated Lists", ""]
        links = []
        for lst in lists:
            lslug = lst.get("slug"); ltitle = _md_escape(lst.get("title") or lslug)
            desc = _md_escape(lst.get("description") or "")
            uri_item = f"grant://lists/{lslug}"
            lines.append(f"- [{ltitle}]({uri_item})" + (f" — {desc}" if desc else ""))
            links.append({"n": len(links) + 1, "text": ltitle, "url": uri_item})
        md = "\n".join(lines)
        return {"ok": True, "type": "grant_lists", "url": "grant://lists", "title": "Grant Curated Lists", "markdown": md,
                "numbered_links": links, "numbered_links_markdown": "\n".join([f"[{l['n']}] {l['text']} -> {l['url']}" for l in links]),
                "forms": [], "forms_markdown": "", "prompt_injection_shield": "ACTIVE",
                "metrics": {"latency_ms": int((time.perf_counter() - started) * 1000), "raw_bytes": 0, "distilled_bytes": len(md.encode('utf-8')), "estimated_tokens_saved": 0, "compression_ratio": 0.0, "savings_percent": 0.0},
                "rendered_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}

    if host == "lists" and path:
        lslug = path.strip("/")
        lst = get_curated_list(lslug)
        if not lst:
            raise ValueError("List not found.")
        data = _get_list_items(lslug, limit=20) if _get_list_items else {}
        items = (data.get("results") or data.get("items") or []) if isinstance(data, dict) else []
        lines = [f"# {_md_escape(lst.get('title') or lslug)}", "", _md_escape(lst.get("description") or ""), ""]
        links = []
        for it in items:
            label = _md_escape(it.get("title") or f"{it.get('namespace')}/{it.get('slug')}")
            uri_item = str(it.get("grant_uri") or f"grant://{it.get('namespace')}/{it.get('slug')}")
            lines.append(f"- [{label}]({uri_item}) — {_md_escape(it.get('security_status') or '')} · {_md_escape(it.get('tagline') or '')}")
            links.append({"n": len(links) + 1, "text": label, "url": uri_item})
        md = "\n".join(lines)
        return {"ok": True, "type": "grant_list", "url": f"grant://lists/{lslug}", "title": lst.get("title") or lslug, "markdown": md,
                "numbered_links": links, "numbered_links_markdown": "\n".join([f"[{l['n']}] {l['text']} -> {l['url']}" for l in links]),
                "forms": [], "forms_markdown": "", "prompt_injection_shield": "ACTIVE",
                "metrics": {"latency_ms": int((time.perf_counter() - started) * 1000), "raw_bytes": 0, "distilled_bytes": len(md.encode('utf-8')), "estimated_tokens_saved": 0, "compression_ratio": 0.0, "savings_percent": 0.0},
                "rendered_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}

    # PAGE / SUBPAGE: grant://{namespace}/{slug} or grant://{namespace}/{slug}/p/{path}
    namespace = host
    rest = path.strip("/")
    if not namespace or not rest:
        result = search_web_pages(q=namespace, category="", limit=10, org_id="anon", plan="free", sort_by="rank", verified_only=False, cursor="")
        md = f"# Grant namespace: {_md_escape(namespace)}\n\nUse grant://{namespace}/<slug>."
        return {"ok": True, "type": "grant_namespace", "url": parts["raw"], "title": namespace, "markdown": md, "numbered_links": [], "numbered_links_markdown": "", "forms": [], "forms_markdown": "", "prompt_injection_shield": "ACTIVE", "metrics": {"latency_ms": int((time.perf_counter() - started) * 1000), "raw_bytes": 0, "distilled_bytes": len(md.encode('utf-8')), "estimated_tokens_saved": 0, "compression_ratio": 0.0, "savings_percent": 0.0}, "results": (result.get("results") or []), "rendered_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}

    segs = [s for s in rest.split("/") if s]
    slug = segs[0]
    subpath = ""
    if len(segs) >= 3 and segs[1] == "p":
        subpath = "/".join(segs[2:])
    elif len(segs) > 1:
        subpath = "/".join(segs[1:])

    if subpath:
        page = get_web_page(namespace, slug)
        from grant.web_router import get_subpage
        sub_full = get_subpage(namespace, slug, subpath) or {}
        sub = sub_full.get("subpage") or None
        if not page or not sub:
            raise ValueError("Grant page/subpage not found.")
        title = _md_escape(sub.get("title") or subpath)
        body = _md_escape(sub.get("content_markdown") or "")
        body, shield = _sanitize_lines(body)
        lines = [f"# {title}", "", f"Grant URI: grant://{namespace}/{slug}/p/{subpath.strip('/')}", f"Parent: grant://{namespace}/{slug}", ""]
        if body:
            lines += ["## Content", "", body[:MAX_MARKDOWN_CHARS]]
        links = [{"n": 1, "text": "Parent page", "url": f"grant://{namespace}/{slug}"}]
        md = "\n".join(lines)
        return {"ok": True, "type": "grant_subpage", "url": f"grant://{namespace}/{slug}/p/{subpath.strip('/')}", "title": title, "markdown": md,
                "numbered_links": links, "numbered_links_markdown": "\n".join([f"[{l['n']}] {l['text']} -> {l['url']}" for l in links]),
                "forms": [], "forms_markdown": "", "prompt_injection_shield": shield,
                "metrics": {"latency_ms": int((time.perf_counter() - started) * 1000), "raw_bytes": len(body.encode('utf-8')), "distilled_bytes": len(md.encode('utf-8')), "estimated_tokens_saved": 0, "compression_ratio": 0.0, "savings_percent": 0.0},
                "page": {"namespace": namespace, "slug": slug, "title": (page or {}).get("title"), "security_status": (page or {}).get("security_status"), "latest_version": ((page or {}).get("releases") or [{}])[0].get("version_tag") if (page or {}).get("releases") else None},
                "rendered_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}

    page = get_web_page(namespace, slug)
    if not page:
        raise ValueError("Grant page not found.")
    md = _page_to_markdown(page, base_url=base_url)
    links = []
    for sp in (page.get("subpages") or [])[:50]:
        pth = str(sp.get("path") or "").lstrip("/")
        links.append({"n": len(links) + 1, "text": _md_escape(sp.get("title") or pth), "url": f"grant://{namespace}/{slug}/p/{pth}"})
    return {"ok": True, "type": "grant_page", "url": f"grant://{namespace}/{slug}", "title": page.get("title") or f"{namespace}/{slug}",
            "markdown": md, "numbered_links": links, "numbered_links_markdown": "\n".join([f"[{l['n']}] {l['text']} -> {l['url']}" for l in links]),
            "forms": [], "forms_markdown": "", "prompt_injection_shield": "ACTIVE",
            "metrics": {"latency_ms": int((time.perf_counter() - started) * 1000), "raw_bytes": 0, "distilled_bytes": len(md.encode('utf-8')), "estimated_tokens_saved": 0, "compression_ratio": 0.0, "savings_percent": 0.0},
            "page": {"namespace": namespace, "slug": slug, "security_status": page.get("security_status"), "kya_id": page.get("kya_id"), "latest_version": ((page.get("releases") or [{}])[0].get("version_tag") if page.get("releases") else None)},
            "rendered_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}


def open_browser_url(url: str, *, mode: str = "markdown") -> dict[str, Any]:
    raw = str(url or "").strip() or "grant://home"
    if raw.lower().startswith("grant://"):
        return resolve_grant_uri(raw)
    # only http/https
    parsed = urlparse(raw)
    if (parsed.scheme or "").lower() not in {"http", "https"}:
        raise ValueError("Only grant:// and http/https URLs are allowed.")
    result = distill_external_url(raw)
    if mode == "links":
        result["markdown"] = result.get("numbered_links_markdown") or ""
    return result
