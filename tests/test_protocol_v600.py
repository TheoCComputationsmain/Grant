"""Grant Protocol v6 Step 1 containment: kill-switch, key rotation, zero leaks."""

from __future__ import annotations

import base64
import json

import pytest
from fastapi.testclient import TestClient

import main
from grant import beacon, protocol_v6


@pytest.fixture(scope="module")
def api():
    with TestClient(main.app, raise_server_exceptions=False) as client:
        yield client


def _decode(token: str):
    body, sig = token.split(".")
    raw = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
    signature = base64.urlsafe_b64decode(sig + "=" * (-len(sig) % 4))
    return json.loads(raw), raw, signature


def test_well_known_v6_rotated_trust_document(api):
    r = api.get("/.well-known/grant-kya.json")
    assert r.status_code == 200
    assert "public" in r.headers.get("cache-control", "")
    assert "must-revalidate" in r.headers.get("cache-control", "")
    assert r.headers.get("access-control-allow-origin") == "*"
    doc = r.json()
    assert doc["schema"] == "grant.kya.v6"
    assert doc["protocol"] == "grant://6.0"
    assert doc["v"] == 6
    assert doc["alg"] == "Ed25519"
    assert doc["kid"] == protocol_v6.ROOT_KID
    assert doc["kid"] != "grant-root-v6"
    assert doc["credentials_enabled"] is False
    assert "grant-root-v6" in doc["revoked_kids"]
    assert "grant-clearinghouse-v6" in doc["revoked_kids"]
    assert doc["root_public_key_hex"] == protocol_v6._v6_root_key().public_bytes().hex()
    assert doc["root_public_key_hex"] != beacon.public_key_hex()
    assert doc["clearinghouse_public_key_hex"] == protocol_v6.clearinghouse_public_key_hex()
    assert doc["voucher"]["enabled"] is False
    assert doc["voucher"]["issuer"] == protocol_v6.CLEARINGHOUSE_KID


@pytest.mark.parametrize("path", ["/.well-known/agent-card.json", "/llms.txt", "/api/mcp"])
def test_no_v6_credentials_on_public_routes(api, path):
    method = api.post if path == "/api/mcp" else api.get
    kwargs = {"json": {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}} if path == "/api/mcp" else {}
    r = method(path, headers={"User-Agent": "ProtocolV6PytestCrawler/1.0"}, **kwargs)
    assert r.status_code == 200
    # Hit-#1 emits verifiable, non-secret crawl receipt headers on public routes.
    # Spendable vouchers and private holder credentials must never leak there.
    for cred in ("x-grant-escrow-voucher", "x-grant-private-key", "x-grant-kya-signing-key"):
        assert not r.headers.get(cred), f"{cred} leaked on {path}"
    if r.headers.get("x-grant-kya"):
        assert r.headers["x-grant-kya"].startswith("status=receipt-tier0;")
    exposed = {h.strip().lower() for h in r.headers.get("Access-Control-Expose-Headers", "").split(",")}
    assert "x-grant-kya" not in exposed
    if "application/json" in r.headers.get("content-type", ""):
        body = r.json()
        meta = body.get("result", {}).get("_meta", {}) if isinstance(body.get("result"), dict) else body.get("_meta", {})
        for k in ("grant_kya", "grant_stamp", "grant_escrow_voucher", "protocol", "agent_id"):
            assert k not in meta


def test_voucher_kill_switch_fails_closed(api, monkeypatch):
    from grant.db import DBUnavailable

    def boom(*a, **k):
        raise DBUnavailable("database circuit open")

    monkeypatch.setattr(main, "db", boom, raising=False)
    monkeypatch.setattr(main, "transaction", boom, raising=False)
    assert protocol_v6.vouchers_enabled() is False
    assert protocol_v6.mint_voucher("grant://agent/stable") == ""
    assert protocol_v6.redeem_voucher("anything") == (False, "vouchers_disabled")

    r = api.post("/v1/escrow/vouchers/redeem", json={"voucher": "anything"})
    assert r.status_code == 503
    assert r.json()["error"] == "vouchers_disabled"


def test_rotated_keys_invalidate_legacy_187009e_credentials(api, monkeypatch):
    """Tokens signed with the 187009e root/clearinghouse keys no longer verify."""
    legacy_root = beacon._signing_key()
    legacy_ch = beacon._KeyPair(legacy_root.seed)
    assert legacy_root.public_bytes().hex() != protocol_v6._v6_root_key().public_bytes().hex()

    legacy_kya = protocol_v6._sign_token(
        {"v": 6, "kid": "grant-root-v6", "agent_id": "grant://agent/legacy", "tier": 0}, legacy_root
    )
    legacy_voucher = protocol_v6._sign_token(
        {"v": 6, "kid": "grant-clearinghouse-v6", "typ": "grant_escrow_voucher"}, legacy_ch
    )
    for tok in (legacy_kya, legacy_voucher):
        _, raw, sig = _decode(tok)
        assert protocol_v6._v6_root_key().verify(raw, sig) is False
        assert protocol_v6._clearinghouse_key().verify(raw, sig) is False

    # Hardened endpoint requires RFC 9421 holder auth first; unsigned legacy replay is rejected.
    monkeypatch.setattr(protocol_v6, "vouchers_enabled", lambda: True)
    r = api.post("/v1/escrow/vouchers/redeem", json={"voucher": legacy_voucher})
    assert r.status_code == 401
    assert r.json()["error"] == "missing_headers"
