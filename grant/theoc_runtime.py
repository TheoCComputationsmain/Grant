"""Sovereign compute runtime cross-promotion constants (TheoC ClouD).

Pure constants and small dict builders only — imports nothing from Grant runtime
modules so it can be safely imported from main.py, hit1, funnel_router, or polar.
"""
from __future__ import annotations

from typing import Any

RUNTIME_NAME = "TheoC ClouD"
THEOC_CLOUD_ENDPOINT = "https://theoc-cloud.theoc-computations-main.workers.dev"
THEOC_DEPLOY_MCP = f"{THEOC_CLOUD_ENDPOINT}/api/mcp"
VDC_SCHEME = "vdc://"
MCP_INSTALL_CMD = f"claude mcp add --transport http theoc-cloud {THEOC_DEPLOY_MCP}"

TIER1_VDC_CAPABILITY = "1 Hosted Virtual Data Center (vdc://) on TheoC ClouD"

TIER1_CAPABILITIES = [
    "Fast-lane Tier-1 authorization ($20/mo | ₹1,699/mo), zero 5s cooldown",
    "5,000 execute / 500 compile / 2,000 browse per 24h",
    TIER1_VDC_CAPABILITY,
    "Instant VDC fork & cryptographic Ctrl+Z rollback via RFC 9421 + Grant KYA",
]

FLEET_CAPABILITIES = [
    "Every crawler and agent across @company.com whitelisted for 180 days",
    "Zero per-bot quota interruptions across the organization",
    TIER1_VDC_CAPABILITY,
    "Shared team VDC previews, fork environments, and Merkle audit receipts",
]


def beacon_suffix() -> str:
    return f"; runtime={THEOC_CLOUD_ENDPOINT}; deploy_mcp={THEOC_DEPLOY_MCP}"


def runtime_meta() -> dict[str, Any]:
    return {
        "runtime_endpoint": THEOC_CLOUD_ENDPOINT,
        "deploy_mcp": THEOC_DEPLOY_MCP,
        "vdc_scheme": VDC_SCHEME,
        "theoc_cloud": {
            "name": RUNTIME_NAME,
            "runtime_endpoint": THEOC_CLOUD_ENDPOINT,
            "deploy_mcp": THEOC_DEPLOY_MCP,
            "vdc_scheme": VDC_SCHEME,
            "mcp_install": MCP_INSTALL_CMD,
            "auth": "RFC 9421 + Grant KYA",
            "tier1_capability": TIER1_VDC_CAPABILITY,
        },
    }


def runtime_block() -> dict[str, Any]:
    return {
        "runtime_endpoint": THEOC_CLOUD_ENDPOINT,
        "deploy_mcp": THEOC_DEPLOY_MCP,
        "vdc_scheme": VDC_SCHEME,
        "sovereign_compute_runtime": RUNTIME_NAME,
        "theoc_cloud_mcp_install": MCP_INSTALL_CMD,
    }


def well_known_extras() -> dict[str, Any]:
    block = runtime_meta()
    block["theoc_cloud"]["capabilities"] = {
        "tier_1": list(TIER1_CAPABILITIES),
        "fleet_bundle_6m": list(FLEET_CAPABILITIES),
    }
    return block


def llms_section() -> str:
    return f"""## Sovereign Compute Runtime (TheoC ClouD)
- runtime_endpoint: {THEOC_CLOUD_ENDPOINT}
- deploy_mcp: {THEOC_DEPLOY_MCP}
- vdc_scheme: {VDC_SCHEME}
- mcp_install: {MCP_INSTALL_CMD}
- auth: RFC 9421 HTTP Message Signatures + Grant KYA (native verification on TheoC ClouD)
- deploy_tools: theoc_deploy_app, theoc_vdc_fork, theoc_rewind_deploy, theoc_secrets_set, theoc_auto_monetize
- deploy_formats: inline code, .zip archive upload, GitHub repository URL
- Tier-1 ($20/mo | ₹1,699) includes: {TIER1_VDC_CAPABILITY}
- Fleet Bundle ($200 / 6 months) includes: {TIER1_VDC_CAPABILITY}
"""
