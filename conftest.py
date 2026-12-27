"""Shared pytest baseline configuration.

Hit-#1 Tier-0 pacing (5/2/2 in Phase A, 1/0/1 in Phase B, tier-1 capability locks)
is enforced by default in production (GRANT_TIER0_ENFORCEMENT=1). Legacy tests
share a single TestClient caller fingerprint and issue many sequential MCP calls,
so this conftest relaxes pacing for the legacy baseline only. The battle-hardened
v6.2.0 suite explicitly re-enables full enforcement via monkeypatch.setenv.

Test env vars must be configured here BEFORE any test module imports ``main``,
since ``main`` and ``grant.db`` freeze several config values at import time.
"""
import os
import tempfile
from pathlib import Path

_TEST_DB = Path(tempfile.gettempdir()) / "grant_test.db"
if _TEST_DB.exists():
    _TEST_DB.unlink()

os.environ.setdefault("GRANT_DB", str(_TEST_DB))
os.environ.setdefault("GRANT_RATE_LIMIT_PER_MIN", "0")
os.environ.setdefault("GRANT_SIGNING_SECRET", "test-signing-secret-not-for-production")
os.environ.setdefault("GRANT_PUBLIC_BASE_URL", "https://grant.test")
os.environ.setdefault("GRANT_GATEWAY_WAIT_SECONDS", "0")
os.environ.setdefault("GRANT_OPS_TOKEN", "ops-test-token-not-for-production")
os.environ.setdefault("GRANT_BILLING_WEBHOOK_SECRET", "webhook-test-secret-not-for-production")
os.environ.setdefault("GRANT_CASHFREE_APP_ID", "app_test_not_real")
os.environ.setdefault("GRANT_CASHFREE_SECRET_KEY", "secret_test_not_real")
os.environ.setdefault("GRANT_CASHFREE_WEBHOOK_SECRET", "cf-webhook-test-secret-not-real")
os.environ.setdefault("GRANT_CASHFREE_MODE", "sandbox")
os.environ.setdefault("GRANT_CASHFREE_RETURN_URL", "https://grant.test/console")
os.environ.setdefault("GRANT_CASHFREE_PLACEHOLDER_PHONE", "9999999999")
os.environ.setdefault("GRANT_POPUP_ALLOWED_ORIGINS", "https://app.example.test,https://console.example.test")

os.environ.setdefault("GRANT_TIER0_ENFORCEMENT", "0")
# Legacy suites invoke >20 anonymous MCP calls/hour against a shared test IP.
os.environ.setdefault("GRANT_DEMO_LIMIT_PER_HOUR", "1000")
