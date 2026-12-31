#!/usr/bin/env python3
"""Idempotent Polar catalog sync for Grant (safe when token is placeholder).

- If POLAR_ACCESS_TOKEN is real: provisions/updates the exact 6/8 active products.
- If missing/placeholder: prints a masked key status table and exits 0.
Never prints secret values.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from grant import commercial_catalog as cc  # noqa: E402


def _mask(v: str) -> str:
    s = str(v or "").strip()
    if not s:
        return "MISSING"
    upper = s.upper()
    if "PLACEHOLDER" in upper or "PASTE" in upper or "YOUR_" in upper:
        return f"PLACEHOLDER(len={len(s)})"
    if len(s) <= 8:
        return "SET(masked)"
    return f"SET({s[:4]}...{s[-4:]},len={len(s)})"


def _load_env_file(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    if not path.exists():
        return out
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        out[k.strip()] = v.strip().strip('"').strip("'")
    return out


def main() -> int:
    # Load local env hints if present (no override of real env).
    for cand in [ROOT.parent / "theoc-cloud" / "data" / "grant_native.env", ROOT / ".env"]:
        for k, v in _load_env_file(cand).items():
            os.environ.setdefault(k, v)

    keys = ["POLAR_ACCESS_TOKEN", "POLAR_WEBHOOK_SECRET", "POLAR_ENV"] + [p["env"] for p in cc.POLAR_PRODUCTS]
    print("POLAR KEY STATUS (masked)")
    for k in keys:
        print(f"- {k}: {_mask(os.environ.get(k, ''))}")

    token = str(os.environ.get("POLAR_ACCESS_TOKEN") or "").strip()
    if not token or "PLACEHOLDER" in token.upper() or "PASTE" in token.upper():
        print("RESULT: SKIPPED (POLAR_ACCESS_TOKEN placeholder/missing). Checkout fallback URLs remain active.")
        print("ACTIVE_CATALOG:")
        for p in cc.POLAR_PRODUCTS:
            print(f"- {p['plan']}: {p['name']} ${p['usd']} {p['interval']} env={p['env']}")
        return 0

    # Real token present: delegate to provisioning script.
    import subprocess
    cmd = [sys.executable, str(ROOT / "scripts" / "provision_polar.py")]
    print("RESULT: RUNNING provision_polar.py")
    return subprocess.call(cmd, cwd=str(ROOT))


if __name__ == "__main__":
    raise SystemExit(main())
