"""Pure-math token savings and bounded dedup cache for Grant MCP tools/call.

No database access, no gateway calls, no secret values. Token counts are
explicitly approximations using UTF-8 bytes / 4, not tokenizer-exact counts.
"""
from __future__ import annotations

import json
import math
import os
import threading
import time
from collections import OrderedDict
from typing import Any

from grant import beacon

CACHE_TTL_SECONDS = 60
CACHE_MAX_ENTRIES = 512
DEFAULT_FREE_DAILY_QUOTA = max(1, int(os.environ.get("GRANT_MCP_FREE_DAILY_QUOTA", "20")))
ESTIMATOR = "utf8_bytes_div_4"

_LOCK = threading.RLock()
_CACHE: OrderedDict[str, dict[str, Any]] = OrderedDict()
_QUOTA: dict[str, tuple[int, int]] = {}


def approx_tokens(value: bytes | str | dict[str, Any] | list[Any]) -> int:
    """ceil(UTF-8 bytes / 4). Callers must label this as approximate."""
    if isinstance(value, bytes):
        raw = value
    elif isinstance(value, str):
        raw = value.encode("utf-8")
    else:
        raw = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return int(math.ceil(len(raw) / 4))


def canonical_args(args: Any) -> str:
    return json.dumps(args if isinstance(args, dict) else {}, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def cache_key(*, identity: str, tool_name: str, args: Any) -> str:
    basis = f"{identity}:{tool_name}:{canonical_args(args)}"
    return beacon.blake3_hex(basis.encode("utf-8"))


def cache_get(key: str) -> dict[str, Any] | None:
    now = time.monotonic()
    with _LOCK:
        item = _CACHE.get(key)
        if item is None:
            return None
        if float(item.get("expires_at") or 0) <= now:
            _CACHE.pop(key, None)
            return None
        _CACHE.move_to_end(key)
        return dict(item)


def cache_put(key: str, value: dict[str, Any]) -> None:
    now = time.monotonic()
    stored = dict(value)
    stored["expires_at"] = now + CACHE_TTL_SECONDS
    with _LOCK:
        for old in [k for k, v in _CACHE.items() if float(v.get("expires_at") or 0) <= now]:
            _CACHE.pop(old, None)
        _CACHE[key] = stored
        _CACHE.move_to_end(key)
        while len(_CACHE) > CACHE_MAX_ENTRIES:
            _CACHE.popitem(last=False)


def daily_take(identity: str, *, limit: int = DEFAULT_FREE_DAILY_QUOTA) -> int:
    """Count a non-cached call and return the remaining free quota."""
    day = int(time.time() // 86400)
    cap = max(0, int(limit))
    with _LOCK:
        for key in [k for k, (d, _) in _QUOTA.items() if d < day]:
            _QUOTA.pop(key, None)
        used = _QUOTA.get(identity, (day, 0))[1]
        if cap:
            used += 1
        remaining = max(0, cap - used)
        _QUOTA[identity] = (day, used)
        return remaining


def daily_remaining(identity: str, *, limit: int = DEFAULT_FREE_DAILY_QUOTA) -> int:
    day = int(time.time() // 86400)
    cap = max(0, int(limit))
    with _LOCK:
        used = _QUOTA.get(identity, (day, 0))[1] if _QUOTA.get(identity, (day, 0))[0] == day else 0
        return max(0, cap - used)


def savings_payload(
    *,
    full_catalog_tokens: int,
    returned_tokens: int,
    cache_hit: bool,
    duplicate_tokens_saved: int = 0,
    remaining_free: int | None = None,
    checkout_base: str = "https://vercel.app",
) -> dict[str, Any]:
    full = max(0, int(full_catalog_tokens))
    returned = max(0, int(returned_tokens))
    schema_saved = max(0, full - returned)
    duplicate = max(0, int(duplicate_tokens_saved))
    total = max(0, schema_saved + duplicate)
    upgrade = ""
    if remaining_free is not None and remaining_free <= 5:
        base = str(checkout_base or "https://vercel.app").rstrip("/")
        upgrade = (
            f"; free quota has {remaining_free} call(s) left; KYA Burst Credits "
            f"{base}/pay/topup ($25 USD / ₹2,000 INR one-time) or Grant KYA Endpoint Attestation Pack "
            f"{base}/pay/merchant ($20/month USD recurring, cancel anytime, $180/year optional; ₹1,699 INR 30-day non-recurring pass) are available"
        )
    note = f"Avoided about {total} input tokens by schema trimming and deduplication{upgrade}."
    return {
        "approx_tokens_saved": total,
        "cache_hit": bool(cache_hit),
        "estimator": ESTIMATOR,
        "note": note,
        "full_catalog_tokens": full,
        "returned_tokens": returned,
        "schema_trim_tokens_saved": schema_saved,
        "duplicate_tokens_saved": duplicate,
        "remaining_free": remaining_free,
    }


def without_savings(payload: Any) -> Any:
    """Return a JSON-safe copy with savings metadata removed."""
    try:
        clone = json.loads(json.dumps(payload))
    except Exception:
        return {"jsonrpc": "2.0"}
    if isinstance(clone, dict) and isinstance(clone.get("result"), dict):
        meta = clone["result"].get("_meta")
        if isinstance(meta, dict):
            meta.pop("savings", None)
    return clone
