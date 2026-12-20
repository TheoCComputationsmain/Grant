#!/usr/bin/env python3
"""Idempotently provision Grant's Polar product catalog and webhook endpoint.

This script never prints secret values: the Polar access token is read from the
environment, and a newly-created webhook secret is held only in the returned
in-memory payload. It uses only the stdlib urllib client so it has no extra
runtime dependency.

Usage (token stays in env; no secret values are printed):
  python scripts/provision_polar.py

Programmatic use (for piping values into `vercel env add` via stdin):
  from scripts.provision_polar import provision
  result = provision()
  # result["env"]["POLAR_WEBHOOK_SECRET"] etc. are in-memory only
"""
from __future__ import annotations

import argparse
import json
import os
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
)

SECRET_ENV_NAMES = {"POLAR_ACCESS_TOKEN", "POLAR_WEBHOOK_SECRET"}


def api_base() -> str:
    return SANDBOX_API_BASE if str(os.environ.get("POLAR_ENV", "")).strip().lower() == "sandbox" else PRODUCTION_API_BASE


def _env(name: str) -> str:
    return str(os.environ.get(name, "") or "").strip()


def _headers(*, token: str, json_body: bool = False) -> dict[str, str]:
    headers = {
        "Authorization": f"Bearer {token}",
        "Polar-Version": POLAR_API_VERSION,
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
        return {"id": endpoint_id, "secret": ""}

    status, created = _request(
        "POST",
        "/webhooks/endpoints",
        token=token,
        payload={"url": WEBHOOK_URL, "format": "raw", "events": list(WEBHOOK_EVENTS)},
        urlopen=urlopen,
    )
    if status not in (200, 201) or not created.get("id"):
        raise ProvisionError(f"Polar create webhook endpoint failed with HTTP {status}")
    return {"id": str(created.get("id") or ""), "secret": str(created.get("secret") or "")}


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
        "env": env_values,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Provision Grant Polar catalog + webhook (no secret output)")
    parser.add_argument(
        "--print-env-keys",
        action="store_true",
        help="Print only environment variable names queued for Vercel (never values).",
    )
    args = parser.parse_args(argv)
    try:
        result = provision()
    except ProvisionError as exc:
        # Safe summary only; exception messages are token/secret-free by construction.
        print(f"provision_failed: {exc}", file=sys.stderr)
        return 1
    queued = sorted(k for k in result["env"] if k not in SECRET_ENV_NAMES or k == "POLAR_WEBHOOK_SECRET")
    print(
        json.dumps(
            {
                "ok": True,
                "api_base": result["api_base"],
                "products_provisioned": len(result["products"]),
                "webhook_secret_captured": result["webhook_secret_captured"],
                "env_keys_queued": queued,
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
