#!/usr/bin/env python3
"""Idempotently provision Grant's Polar product catalog and webhook endpoint.

No stdout values: never print token/key/webhook secret values. Safe status lines only.
Fail loudly if an existing same-name product price/interval mismatches.
Skip webhook secret sync/rotation when endpoint already exists.

Usage (token stays in env; no secret values are printed):
  python scripts/provision_polar.py
  POLAR_ENV=sandbox python scripts/provision_polar.py
"""
from __future__ import annotations
import shutil

import argparse
import json
import os
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Mapping, Sequence

POLAR_API_VERSION = "2026-10"
PRODUCTION_API_BASE = "https://api.polar.sh/v1"
SANDBOX_API_BASE = "https://sandbox-api.polar.sh/v1"
WEBHOOK_URL = "https://grant-approve.vercel.app/webhooks/polar"
WEBHOOK_EVENTS = ["order.paid", "subscription.active", "subscription.updated"]

PRODUCTS: tuple[dict[str, Any], ...] = (
    {
        "name": "Grant Plus",
        "env": "POLAR_PRODUCT_ID_PLUS",
        "recurring_interval": "month",
        "prices": [{"amount_type": "fixed", "price_currency": "usd", "price_amount": 5000}],
    },
    {
        "name": "Grant Pro",
        "env": "POLAR_PRODUCT_ID_PRO",
        "recurring_interval": "month",
        "prices": [{"amount_type": "fixed", "price_currency": "usd", "price_amount": 50000}],
    },
    {
        "name": "Grant Enterprise",
        "env": "POLAR_PRODUCT_ID_ENTERPRISE",
        "recurring_interval": "month",
        "prices": [{"amount_type": "fixed", "price_currency": "usd", "price_amount": 550000}],
    },
    {
        "name": "Grant Meter Settlement",
        "env": "POLAR_PRODUCT_ID_METER",
        "recurring_interval": None,
        "prices": [{"amount_type": "fixed", "price_currency": "usd", "price_amount": 1000}],
    },
    {
        "name": "Grant KYA Endpoint Attestation Pack",
        "env": "POLAR_PRODUCT_ID_LISTING",
        "recurring_interval": "month",
        "description": "Recurring endpoint attestation pack: automated Ed25519 endpoint attestation, signed agent-card cryptographic validation, continuous weekly agent-card.json re-verification, drift/expiry alerts, and a live Green Gate gPass credential for developer APIs and remote MCP servers. Cancel anytime. Directory inclusion on Grant remains free and merit-based.",
        "prices": [{"amount_type": "fixed", "price_currency": "usd", "price_amount": 2000}],
    },
    {
        "name": "Grant KYA Endpoint Attestation Pack (Yearly)",
        "env": "POLAR_PRODUCT_ID_LISTING_YEARLY",
        "recurring_interval": "year",
        "description": "Yearly endpoint attestation pack: automated Ed25519 endpoint attestation, signed agent-card cryptographic validation, continuous weekly agent-card.json re-verification, drift/expiry alerts, and a live Green Gate gPass credential for developer APIs and remote MCP servers. Cancel anytime. Directory inclusion on Grant remains free and merit-based.",
        "prices": [{"amount_type": "fixed", "price_currency": "usd", "price_amount": 18000}],
    },
    {
        "name": "Grant KYA Burst Top-Up",
        "env": "POLAR_PRODUCT_ID_TOPUP",
        "recurring_interval": None,
        "prices": [{"amount_type": "fixed", "price_currency": "usd", "price_amount": 2500}],
    },
)

SECRET_ENV_NAMES = {"POLAR_ACCESS_TOKEN", "POLAR_WEBHOOK_SECRET"}


def api_base() -> str:
    return SANDBOX_API_BASE if str(os.environ.get("POLAR_ENV", "")).strip().lower() == "sandbox" else PRODUCTION_API_BASE


def _env(name: str) -> str:
    return str(os.environ.get(name, "") or "").strip()


def _headers(*, token: str, json_body: bool = False) -> dict[str, str]:
    headers = {
        "Authorization": f"Bearer {token}",
        "Polar-Version": POLAR_API_VERSION, "User-Agent": "Grant-Provision/1.0",
        "Accept": "application/json",
    }
    if json_body:
        headers["Content-Type"] = "application/json"
    return headers


class ProvisionError(RuntimeError):
    """Raised for provisioning failures; messages never include tokens/secrets."""


def _request(
    method: str,
    path: str,
    *,
    token: str,
    payload: dict[str, Any] | None = None,
    urlopen: Callable[..., Any] = urllib.request.urlopen,
) -> tuple[int, Any]:
    url = api_base().rstrip("/") + path
    data = None
    headers = _headers(token=token, json_body=payload is not None)
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=headers, method=method.upper())
    try:
        with urlopen(req, timeout=30) as resp:
            status = int(getattr(resp, "status", 0) or 0)
            raw = resp.read()
    except urllib.error.HTTPError as exc:  # status only; never echo response body (may contain secret material)
        raise ProvisionError(f"Polar {method.upper()} {path} failed with HTTP {exc.code}") from None
    except Exception as exc:
        raise ProvisionError(f"Polar {method.upper()} {path} request failed ({type(exc).__name__})") from None
    if not raw:
        return status, {}
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except Exception:
        raise ProvisionError(f"Polar {method.upper()} {path} returned non-JSON") from None
    if isinstance(parsed, dict):
        return status, parsed
    if isinstance(parsed, list):
        return status, [x for x in parsed if isinstance(x, dict)]
    return status, {}


def _list_all(
    path: str,
    *,
    token: str,
    urlopen: Callable[..., Any] = urllib.request.urlopen,
    limit: int = 100,
) -> list[dict[str, Any]]:
    """Fetch all pages from a Polar list endpoint (idempotent lookups)."""
    items: list[dict[str, Any]] = []
    page = 1
    while True:
        query = urllib.parse.urlencode({"limit": limit, "page": page})
        _status, data = _request("GET", f"{path}?{query}", token=token, urlopen=urlopen)
        if isinstance(data, list):
            batch = [x for x in data if isinstance(x, dict)]
        elif isinstance(data, dict) and isinstance(data.get("items"), list):
            batch = [x for x in data["items"] if isinstance(x, dict)]
        else:
            raise ProvisionError(f"Polar list {path} returned an invalid payload")
        items.extend(batch)
        if len(batch) < limit:
            break
        page += 1
        if page > 50:
            raise ProvisionError(f"Polar list {path} exceeded pagination safety limit")
    return items


def _price_signature(price: Mapping[str, Any]) -> tuple[Any, Any, Any]:
    amount = price.get("price_amount", price.get("amount"))
    amount_type = str(price.get("amount_type") or "fixed").lower()
    currency = str(price.get("price_currency") or "usd").lower()
    return amount_type, amount, currency


def _product_matches(product: Mapping[str, Any], spec: Mapping[str, Any]) -> bool:
    """Strict match: fail loudly if a same-named product differs from the catalog."""
    if str(product.get("name") or "").strip() != str(spec["name"]):
        return False
    if product.get("recurring_interval") != spec["recurring_interval"]:
        raise ProvisionError(f"Polar product '{spec['name']}' exists with a different recurring_interval")
    prices = [p for p in (product.get("prices") or []) if isinstance(p, Mapping)]
    if len(prices) != len(spec["prices"]):
        raise ProvisionError(f"Polar product '{spec['name']}' exists with a different price set")
    expected = sorted(_price_signature(p) for p in spec["prices"])
    actual = sorted(_price_signature(p) for p in prices)
    if actual != expected:
        raise ProvisionError(f"Polar product '{spec['name']}' exists with different fixed price(s)")
    return True


def provision_products(
    *,
    token: str,
    urlopen: Callable[..., Any] = urllib.request.urlopen,
    existing: Sequence[Mapping[str, Any]] | None = None,
) -> dict[str, str]:
    """Return {ENV_NAME: product_id}; never create a duplicate same-name product."""
    products = list(existing if existing is not None else _list_all("/products/", token=token, urlopen=urlopen))
    env_ids: dict[str, str] = {}
    for spec in PRODUCTS:
        found = next((p for p in products if _product_matches(p, spec)), None)
        if found is None:
            if any(str(p.get("name") or "").strip() == str(spec["name"]) for p in products):
                raise ProvisionError(f"Polar product '{spec['name']}' name collision with mismatched configuration")
            status, created = _request("POST", "/products/", token=token, payload=spec, urlopen=urlopen)
            if status not in (200, 201) or not created.get("id"):
                raise ProvisionError(f"Polar create product '{spec['name']}' failed with HTTP {status}")
            products.append(created)
            found = created
        product_id = str(found.get("id") or "").strip()
        if not product_id:
            raise ProvisionError(f"Polar product '{spec['name']}' has no id")
        env_ids[str(spec["env"])] = product_id
    return env_ids


def provision_webhook(
    *,
    token: str,
    urlopen: Callable[..., Any] = urllib.request.urlopen,
    existing: Sequence[Mapping[str, Any]] | None = None,
) -> dict[str, str]:
    """Return endpoint id plus secret only when a new endpoint was created."""
    endpoints = list(
        existing if existing is not None else _list_all("/webhooks/endpoints", token=token, urlopen=urlopen)
    )
    same_url = [e for e in endpoints if str(e.get("url") or "").strip().rstrip("/") == WEBHOOK_URL.rstrip("/")]
    if same_url:
        endpoint_id = str(same_url[0].get("id") or "").strip()
        return {"id": endpoint_id, "secret": "", "created": False}

    status, created = _request(
        "POST",
        "/webhooks/endpoints",
        token=token,
        payload={"url": WEBHOOK_URL, "format": "raw", "events": list(WEBHOOK_EVENTS)},
        urlopen=urlopen,
    )
    if status not in (200, 201) or not created.get("id"):
        raise ProvisionError(f"Polar create webhook endpoint failed with HTTP {status}")
    return {"id": str(created.get("id") or ""), "secret": str(created.get("secret") or ""), "created": True}


def provision(
    *,
    urlopen: Callable[..., Any] = urllib.request.urlopen,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Provision catalog + webhook. Secrets live only in the returned dict."""
    environ = env if env is not None else os.environ
    token = str(environ.get("POLAR_ACCESS_TOKEN", "") or "").strip()
    if not token:
        raise ProvisionError("POLAR_ACCESS_TOKEN is required")
    products = provision_products(token=token, urlopen=urlopen)
    webhook = provision_webhook(token=token, urlopen=urlopen)
    env_values = dict(products)
    if webhook.get("secret"):
        env_values["POLAR_WEBHOOK_SECRET"] = str(webhook["secret"])
    return {
        "api_base": api_base(),
        "products": products,
        "webhook_endpoint_id": webhook.get("id", ""),
        "webhook_secret_captured": bool(webhook.get("secret")),
        "webhook_created": bool(webhook.get("created")),
        "env": env_values,
    }


def _vercel_env_replace(name: str, value: str, *, project: str = "grant-consent", environment: str = "production") -> bool:
    """Replace a Vercel env var via stdin (rm then add). Never prints the value."""
    if not value:
        return False
    vercel = shutil.which("vercel") or "vercel"
    # Remove existing (ignore failure when missing), then add via stdin.
    subprocess.run([vercel, "env", "rm", name, environment, "--yes"], text=True, capture_output=True)
    proc = subprocess.run([vercel, "env", "add", name, environment, "--yes"], input=(value + "\n"), text=True, capture_output=True)
    return proc.returncode == 0


def sync_vercel_env(env_values: Mapping[str, str], *, token_present: bool, project: str = "grant-consent") -> dict[str, bool]:
    """Pipe selected env vars to Vercel production via stdin. No secret output."""
    results: dict[str, bool] = {}
    # Always pipe POLAR_ACCESS_TOKEN only when present (value not passed here; caller handles).
    for name, value in env_values.items():
        if not value:
            continue
        # POLAR_WEBHOOK_SECRET is only included when newly created by provision().
        results[name] = _vercel_env_replace(name, value, project=project, environment="production")
    if token_present:
        # token value comes from environment; pipe without exposing.
        tok = str(os.environ.get("POLAR_ACCESS_TOKEN") or "").strip()
        if tok:
            results["POLAR_ACCESS_TOKEN"] = _vercel_env_replace("POLAR_ACCESS_TOKEN", tok, project=project, environment="production")
    return results


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Provision Grant Polar catalog + webhook (no secret output)")
    parser.add_argument("--print-env-keys", action="store_true", help="Print only environment variable names queued for Vercel (never values).")
    parser.add_argument("--sync-vercel", action="store_true", help="Pipe env values to Vercel production via stdin (no secret output).")
    args = parser.parse_args(argv)

    token_present = bool(str(os.environ.get("POLAR_ACCESS_TOKEN") or "").strip())
    if not token_present:
        print(json.dumps({"ok": True, "skipped": True, "reason": "POLAR_ACCESS_TOKEN_missing", "message": "POLAR_ACCESS_TOKEN not present; script ready. No API calls made."}, separators=(",", ":")))
        return 0

    try:
        result = provision()
    except ProvisionError as exc:
        print(f"provision_failed: {exc}", file=sys.stderr)
        return 1

    queued = sorted(result["env"].keys())
    vercel_sync = None
    if args.sync_vercel:
        vercel_sync = sync_vercel_env(result["env"], token_present=True)
    print(
        json.dumps(
            {
                "ok": True,
                "api_base": result["api_base"],
                "products_provisioned": len(result["products"]),
                "webhook_secret_captured": result["webhook_secret_captured"],
                "webhook_created": result["webhook_created"],
                "env_keys_queued": queued,
                "vercel_env_synced": None if vercel_sync is None else sorted([k for k, v in vercel_sync.items() if v]),
            },
            separators=(",", ":"),
        )
    )
    if args.print_env_keys:
        for name in queued:
            print(name)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
