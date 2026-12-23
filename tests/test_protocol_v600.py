"""Grant Protocol v6 self-contained gStamp / KYA / escrow voucher suite."""

from __future__ import annotations

import base64
import json
import time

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


def _verify(token: str, key) -> dict:
    payload, raw, signature = _decode(token)
    assert key.verify(raw, signature) is True
    return payload


def test_well_known_v6_trust_document(api):
    r = api.get("/.well-known/grant-kya.json")
    assert r.status_code == 200
    assert "public" in r.headers.get("cache-control", "")
    assert r.headers.get("access-control-allow-origin") == "*"
    doc = r.json()
    assert doc["schema"] == "grant.kya.v6"
    assert doc["protocol"] == "grant://6.0"
    assert doc["v"] == 6
    assert doc["alg"] == "Ed25519"
    assert len(doc["root_public_key_hex"]) == 64
    assert len(doc["clearinghouse_public_key_hex"]) == 64
    assert doc["root_public_key_hex"] == beacon.public_key_hex()
    assert doc["clearinghouse_public_key_hex"] == protocol_v6.clearinghouse_public_key_hex()
    assert doc["pow"]["difficulty_bits"] in {4, 8, 12, 16}
    assert doc["pow"]["difficulty_target"] == "0" * (doc["pow"]["difficulty_bits"] // 4)
    assert doc["claims"] == {"tier": 0, "max_rps": 2, "rewind_capable": True, "trade_enabled": True}
    assert doc["voucher"]["micro_credits"] == 100
    assert doc["voucher"]["usd_equivalent"] == 0.0001
    assert doc["headers"] == {
        "kya": "X-Grant-KYA",
        "stamp": "X-Grant-Stamp",
        "voucher": "X-Grant-Escrow-Voucher",
    }
    assert doc["verification"]["offline"] is True
    assert doc["verification"]["no_callback_required"] is True
    assert doc["verification"]["local_verify_ms_target"] == 0.5


@pytest.mark.parametrize("path", ["/.well-known/agent-card.json", "/llms.txt", "/api/mcp"])
def test_v6_headers_auto_minted_on_every_response(api, path):
    method = api.post if path == "/api/mcp" else api.get
    kwargs = {"json": {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}} if path == "/api/mcp" else {}
    r = method(path, headers={"User-Agent": "ProtocolV6PytestCrawler/1.0"}, **kwargs)
    assert r.status_code == 200

    kya_tok = r.headers.get("X-Grant-KYA", "")
    stamp_tok = r.headers.get("X-Grant-Stamp", "")
    voucher_tok = r.headers.get("X-Grant-Escrow-Voucher", "")
    for tok in (kya_tok, stamp_tok, voucher_tok):
        assert tok and len(tok.split(".")) == 2

    root = beacon._signing_key()
    ch = protocol_v6._clearinghouse_key()
    kya = _verify(kya_tok, root)
    stamp = _verify(stamp_tok, root)
    voucher = _verify(voucher_tok, ch)

    assert kya["v"] == 6
    assert kya["tier"] == 0
    assert kya["max_rps"] == 2
    assert kya["rewind_capable"] is True
    assert kya["trade_enabled"] is True
    assert kya["agent_id"].startswith("grant://agent/")
    assert kya["expires_at"] > kya["issued_at"] > 0

    assert stamp["v"] == 6
    assert stamp["typ"] == "grant_pow_stamp"
    assert stamp["agent_id"] == kya["agent_id"]
    assert stamp["timestamp"] == stamp["issued_at"]
    assert stamp["difficulty_target"] == "0" * (stamp["difficulty_bits"] // 4)
    assert stamp["max_rps"] == 2
    pow_input = (
        f"grant-v6-pow|{stamp['agent_id']}|{stamp['timestamp']}|"
        f"{stamp['difficulty_target']}|{stamp['nonce']}"
    ).encode("utf-8")
    computed = beacon.blake3_hex(pow_input) if stamp["hash_alg"] == "BLAKE3" else __import__("hashlib").sha256(pow_input).hexdigest()
    assert computed == stamp["pow_hash"]
    assert stamp["pow_hash"].startswith(stamp["difficulty_target"])

    assert voucher["v"] == 6
    assert voucher["typ"] == "grant_escrow_voucher"
    assert voucher["agent_id"] == kya["agent_id"]
    assert voucher["issuer"] == "grant-clearinghouse-v6"
    assert voucher["micro_credits"] == 100
    assert voucher["usd_equivalent"] == 0.0001
    assert len(voucher["nonce"]) >= 16
    assert voucher["expires_at"] > voucher["issued_at"] > 0
    assert r.headers.get("X-Grant-KYA-ID")  # legacy stateless KYA header preserved
    assert "X-Grant-KYA" in r.headers.get("Access-Control-Expose-Headers", "")


def test_mcp_meta_carries_v6_tokens_and_v5_stamp_preserved(api):
    r = api.post("/api/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert r.status_code == 200
    meta = r.json()["result"]["_meta"]
    assert meta["protocol"] == "grant://6.0"
    assert meta["grant_kya"] == r.headers["X-Grant-KYA"]
    assert meta["grant_stamp"] == r.headers["X-Grant-Stamp"]
    assert meta["grant_escrow_voucher"] == r.headers["X-Grant-Escrow-Voucher"]
    assert meta["agent_id"] == _decode(r.headers["X-Grant-KYA"])[0]["agent_id"]
    assert r.headers.get("X-Grant-KYA-ID")  # legacy stateless KYA id preserved
    assert meta["voucher_micro_credits"] == 100
    assert meta["voucher_usd_equivalent"] == 0.0001
    # v5 JSON stamp stays available under X-Grant-Stamp-V5; v6 is the detached token.
    v5 = r.headers.get("X-Grant-Stamp-V5", "")
    assert v5.lstrip().startswith("{")
    assert '"payload"' in v5


def test_v6_minting_is_stateless_and_rejects_tampering(api, monkeypatch):
    from grant.db import DBUnavailable

    def boom(*a, **k):
        raise DBUnavailable("database circuit open")

    monkeypatch.setattr(main, "db", boom, raising=False)
    monkeypatch.setattr(main, "transaction", boom, raising=False)

    r = api.post("/api/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert r.status_code == 200
    assert r.headers.get("X-Grant-KYA")
    assert r.headers.get("X-Grant-Stamp")
    assert r.headers.get("X-Grant-Escrow-Voucher")

    kya_tok, stamp_tok, voucher_tok = (
        r.headers["X-Grant-KYA"], r.headers["X-Grant-Stamp"], r.headers["X-Grant-Escrow-Voucher"]
    )
    payload, raw, sig = _decode(kya_tok)
    forged = json.dumps({**payload, "tier": 9}, sort_keys=True, separators=(",", ":")).encode("utf-8")
    assert beacon._signing_key().verify(forged, sig) is False
    assert beacon._signing_key().verify(raw, b"\x00" * 64) is False
    assert protocol_v6._clearinghouse_key().verify(raw, sig) is False  # wrong key

    # Voucher nonces are unique per mint, while agent identity stays stable.
    v1 = protocol_v6.voucher_payload("grant://agent/stable", now=1_700_000_000)
    v2 = protocol_v6.voucher_payload("grant://agent/stable", now=1_700_000_000)
    assert v1["nonce"] != v2["nonce"]
    assert v1["agent_id"] == v2["agent_id"]

    # PoW cache makes repeated stamps cheap and deterministic for the same second.
    s1 = protocol_v6.mint_stamp("grant://agent/cachecheck", now=1_700_000_000)
    s2 = protocol_v6.mint_stamp("grant://agent/cachecheck", now=1_700_000_000)
    assert s1 == s2
