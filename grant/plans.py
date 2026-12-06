"""Plan tiers, limits, and trial rules for Grant.

This module is intentionally dependency-free. It defines the commercial contract
that the approval UI, console, usage meter, and billing webhook all share.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

ANNUAL_DISCOUNT = 0.20
TRIAL_DAYS = 14
MIRA_BUNDLE_USD = 30
MIRA_BUNDLE_INR = 2_000
MIRA_FREE_DAILY_HOURS = 2
MIRA_FREE_DAILY_SECONDS = MIRA_FREE_DAILY_HOURS * 60 * 60
REFERRAL_REWARDS: dict[int, str] = {20: "plus", 50: "pro", 100: "enterprise"}
REFERRAL_REWARD_DAYS = 30
REFERRAL_ANNUAL_UNLOCK_COUNT = 100
REFERRAL_ANNUAL_UNLOCK_SLUG = "enterprise_mira_referral_annual"
REFERRAL_ANNUAL_UNLOCK_USD = 150

HOLIDAY_SALE_NAME = "Holiday Founder's Lock-In"
HOLIDAY_SALE_END = "2026-12-31"
HOLIDAY_MONTHLY_DISCOUNT = 0.40
HOLIDAY_MONTHLY_USD: dict[str, int] = {
    "plus": 12,
    "plus_mira": 30,
    "pro": 90,
    "pro_mira": 108,
}
HOLIDAY_ANNUAL_OFFERS: dict[str, dict[str, Any]] = {
    "pro_mira_holiday_annual": {
        "id": "pro_mira_holiday_annual",
        "name": "Holiday Pro + Mira Annual",
        "base_tier": "pro",
        "cycle": "annual",
        "monthly_equivalent_usd": 500,
        "amount_usd": 500,
        "amount_inr": 50_000,
        "regular_amount_usd": 2_160,
        "label": "$500 / year",
        "regular_label": "$2,160/yr",
        "positioning": "Full Grant Pro + 5 concurrent Mira workers for a full year at $500 upfront.",
        "badge": "Holiday annual",
    },
    "enterprise_mira_holiday_annual": {
        "id": "enterprise_mira_holiday_annual",
        "name": "Holiday Enterprise + Mira Annual",
        "base_tier": "enterprise",
        "cycle": "annual",
        "monthly_equivalent_usd": 8000,
        "amount_usd": 8_000,
        "amount_inr": 800_000,
        "regular_amount_usd": 48_000,
        "label": "$8,000 / year",
        "regular_label": "$48,000/yr",
        "positioning": "Full Grant Enterprise + full Mira 24/7 AI Agent suite for a full year at $8,000 upfront.",
        "badge": "Founding 6 Organizations Offer",
    },
}
HOLIDAY_MONTHLY_SLUGS: dict[str, str] = {
    "plus": "plus_holiday_monthly",
    "plus_mira": "plus_mira_holiday_monthly",
    "pro": "pro_holiday_monthly",
    "pro_mira": "pro_mira_holiday_monthly",
}


@dataclass(frozen=True)
class Tier:
    id: str
    name: str
    monthly_usd: int | None
    annual_usd: float | None
    monthly_inr: int | None
    annual_inr: float | None
    approvals_per_month: int | None
    log_retention_days: int | None
    approvers: int | None
    channels: tuple[str, ...]
    spend_caps: bool
    conditional_rules: bool
    badge: str = ""
    positioning: str = ""
    features: tuple[str, ...] = ()
    conditional_auto_approve: bool = False
    instant_delivery: bool = False
    multi_approver_routing: bool = False
    mobile_channels: bool = False
    compliance_exports: bool = False
    white_label: bool = False
    sso_saml: bool = False
    siem_streaming: bool = False
    escrow_bundles: bool = False
    affect_engine: bool = False
    robotics_bus: bool = False
    autonomous_agents: bool = False


TIERS: dict[str, Tier] = {
    "free": Tier(
        id="free",
        name="Free",
        monthly_usd=0,
        annual_usd=0,
        monthly_inr=0,
        annual_inr=0,
        approvals_per_month=1_000,
        log_retention_days=7,
        approvers=1,
        channels=("email", "web"),
        spend_caps=False,
        conditional_rules=False,
        positioning="For trying an agent safely before it touches real money or users.",
        features=(
            "Basic Approve once / Always allow pop-up",
            "Email & Web links (1,000/mo)",
            "7-day audit trail",
        ),
    ),
    "plus": Tier(
        id="plus",
        name="Plus",
        monthly_usd=20,
        annual_usd=round(20 * 12 * (1 - ANNUAL_DISCOUNT), 2),
        monthly_inr=2_400,
        annual_inr=round(2_400 * 12 * (1 - ANNUAL_DISCOUNT), 2),
        approvals_per_month=15_000,
        log_retention_days=30,
        approvers=1,
        channels=("email", "web", "slack", "webhook"),
        spend_caps=True,
        conditional_rules=True,
        badge="Most popular for production",
        positioning="For solo builders putting an agent into production with real users or money.",
        features=(
            "Auto-approve rules (spend/scope caps)",
            "Slack & Webhook instant approvals (15,000/mo)",
            "30-day audit log retention",
        ),
        conditional_auto_approve=True,
        instant_delivery=True,
        affect_engine=True,
    ),
    "pro": Tier(
        id="pro",
        name="Pro",
        monthly_usd=150,
        annual_usd=round(150 * 12 * (1 - ANNUAL_DISCOUNT), 2),
        monthly_inr=12_600,
        annual_inr=round(12_600 * 12 * (1 - ANNUAL_DISCOUNT), 2),
        approvals_per_month=100_000,
        log_retention_days=365,
        approvers=15,
        channels=("email", "web", "slack", "webhook", "sms", "whatsapp"),
        spend_caps=True,
        conditional_rules=True,
        badge="For compliance teams",
        positioning="For companies and engineering teams running agents across departments with compliance needs.",
        features=(
            "Multi-approver routing & role rules",
            "SMS / WhatsApp approval alerts (100,000/mo)",
            "1-year audit trail + CSV/JSON exports",
        ),
        conditional_auto_approve=True,
        instant_delivery=True,
        multi_approver_routing=True,
        mobile_channels=True,
        compliance_exports=True,
        escrow_bundles=True,
        affect_engine=True,
        autonomous_agents=True,
    ),
    "enterprise": Tier(
        id="enterprise",
        name="Enterprise",
        monthly_usd=4_000,
        annual_usd=None,
        monthly_inr=340_000,
        annual_inr=None,
        approvals_per_month=None,
        log_retention_days=None,
        approvers=None,
        channels=("email", "web", "slack", "webhook", "sms", "whatsapp", "custom"),
        spend_caps=True,
        conditional_rules=True,
        badge="Book a call",
        positioning="For large organizations and platforms embedding Grant at scale under strict security and legal procurement.",
        features=(
            "White-label domain & custom branding",
            "SSO / SAML & org directory sync",
            "99.99% SLA + real-time SIEM log streaming",
        ),
        conditional_auto_approve=True,
        instant_delivery=True,
        multi_approver_routing=True,
        mobile_channels=True,
        compliance_exports=True,
        white_label=True,
        sso_saml=True,
        siem_streaming=True,
        escrow_bundles=True,
        affect_engine=True,
        robotics_bus=True,
        autonomous_agents=True,
    ),
}

ORDER = ("free", "plus", "pro", "enterprise")
PLAN_RANK = {name: index for index, name in enumerate(ORDER)}


@dataclass(frozen=True)
class Bundle:
    """Optional ``+ Mira`` commercial bundle layered on a Grant core tier."""

    id: str
    name: str
    base_tier: str
    monthly_usd: int
    monthly_inr: int
    annual_usd: float | None
    annual_inr: float | None
    badge: str = ""
    positioning: str = ""
    features: tuple[str, ...] = ()
    mira_included: bool = True
    dedicated_fleet: bool = False


BUNDLES: dict[str, Bundle] = {
    "plus_mira": Bundle(
        id="plus_mira",
        name="Plus + Mira",
        base_tier="plus",
        monthly_usd=TIERS["plus"].monthly_usd + MIRA_BUNDLE_USD,
        monthly_inr=TIERS["plus"].monthly_inr + MIRA_BUNDLE_INR,
        annual_usd=round(
            (TIERS["plus"].monthly_usd + MIRA_BUNDLE_USD) * 12 * (1 - ANNUAL_DISCOUNT), 2
        ),
        annual_inr=round(
            (TIERS["plus"].monthly_inr + MIRA_BUNDLE_INR) * 12 * (1 - ANNUAL_DISCOUNT), 2
        ),
        badge="Most popular with Mira",
        positioning="Grant Plus plus 24/7 always-on Mira execution while your devices are off.",
        features=(
            "Everything in Grant Plus",
            "24/7 continuous device-off Mira execution",
            "Up to 15 concurrent background tasks",
            "Persistent cross-device memory",
        ),
    ),
    "pro_mira": Bundle(
        id="pro_mira",
        name="Pro + Mira",
        base_tier="pro",
        monthly_usd=TIERS["pro"].monthly_usd + MIRA_BUNDLE_USD,
        monthly_inr=TIERS["pro"].monthly_inr + MIRA_BUNDLE_INR,
        annual_usd=round(
            (TIERS["pro"].monthly_usd + MIRA_BUNDLE_USD) * 12 * (1 - ANNUAL_DISCOUNT), 2
        ),
        annual_inr=round(
            (TIERS["pro"].monthly_inr + MIRA_BUNDLE_INR) * 12 * (1 - ANNUAL_DISCOUNT), 2
        ),
        badge="For specialist teams",
        positioning="Grant Pro plus five specialized Mira workers and automated Ctrl+Z rules.",
        features=(
            "Everything in Grant Pro",
            "5 specialized concurrent Mira workers",
            "Automated Grant Ctrl+Z rewind rules",
            "Persistent memory + 50 active tasks",
        ),
    ),
    "enterprise_mira_fleet": Bundle(
        id="enterprise_mira_fleet",
        name="Enterprise + Dedicated Mira Fleet",
        base_tier="enterprise",
        monthly_usd=TIERS["enterprise"].monthly_usd + 50,
        monthly_inr=TIERS["enterprise"].monthly_inr + 5_000,
        annual_usd=None,
        annual_inr=None,
        badge="Dedicated capacity",
        positioning=(
            "Everything in Grant Enterprise, which already includes Mira free, plus a "
            "dedicated Mira execution fleet with priority capacity."
        ),
        features=(
            "Everything in Grant Enterprise",
            "Mira included free at $4,000/mo",
            "Dedicated Mira fleet + priority capacity",
            "Custom fleet SLA and capacity review",
        ),
        dedicated_fleet=True,
    ),
}
BUNDLE_ORDER = ("plus_mira", "pro_mira", "enterprise_mira_fleet")


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime | None = None) -> str:
    return (dt or utcnow()).isoformat(timespec="seconds").replace("+00:00", "Z")


def parse(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def tier(name: str) -> Tier:
    key = str(name or "").strip().lower()
    return TIERS.get(key, TIERS["free"])


def canonical_slug(name: str) -> str:
    """Normalize checkout aliases without changing the core tier contract."""
    key = str(name or "").strip().lower().replace("-", "_")
    if key == "concierge":
        return "plus"
    return key


def bundle(name: str) -> Bundle | None:
    return BUNDLES.get(canonical_slug(name))


def holiday_offer(name: str) -> dict[str, Any] | None:
    key = canonical_slug(name)
    return HOLIDAY_ANNUAL_OFFERS.get(key)


def is_holiday_slug(name: str) -> bool:
    key = canonical_slug(name)
    return key in HOLIDAY_MONTHLY_USD.values() or key in set(HOLIDAY_MONTHLY_SLUGS.values()) or key in HOLIDAY_ANNUAL_OFFERS or key == REFERRAL_ANNUAL_UNLOCK_SLUG


def holiday_base_slug(name: str) -> str:
    key = canonical_slug(name)
    for base, slug in HOLIDAY_MONTHLY_SLUGS.items():
        if key == slug:
            return base
    if key in HOLIDAY_ANNUAL_OFFERS:
        return str(HOLIDAY_ANNUAL_OFFERS[key]["id"])
    return ""


def billing_tier(name: str) -> str:
    """Map any checkout slug to the Grant core tier it activates."""
    key = canonical_slug(name)
    selected_bundle = BUNDLES.get(key)
    if selected_bundle:
        return selected_bundle.base_tier
    offer = HOLIDAY_ANNUAL_OFFERS.get(key)
    if offer:
        return str(offer["base_tier"])
    if key == REFERRAL_ANNUAL_UNLOCK_SLUG:
        return "enterprise"
    for base, slug in HOLIDAY_MONTHLY_SLUGS.items():
        if key == slug:
            return billing_tier(base)
    return key if key in TIERS else "free"


def mira_included(name: str) -> bool:
    """Enterprise always includes Mira free; bundles include it explicitly."""
    key = canonical_slug(name)
    if key in BUNDLES:
        return BUNDLES[key].mira_included
    if key in HOLIDAY_ANNUAL_OFFERS:
        return True
    if key == REFERRAL_ANNUAL_UNLOCK_SLUG:
        return True
    for base, slug in HOLIDAY_MONTHLY_SLUGS.items():
        if key == slug:
            return mira_included(base)
    return key == "enterprise"


def mira_worker_room(name: str) -> int:
    """Concurrent Mira workers for the displayed standalone/bundled tiers."""
    key = canonical_slug(name)
    if key in BUNDLES:
        base = BUNDLES[key].base_tier
        if base == "pro":
            return 5
        if base == "enterprise":
            return 50
        return 15
    if key in HOLIDAY_ANNUAL_OFFERS:
        base = str(HOLIDAY_ANNUAL_OFFERS[key]["base_tier"])
        return 50 if base == "enterprise" else 5
    if key == REFERRAL_ANNUAL_UNLOCK_SLUG:
        return 50
    for base, slug in HOLIDAY_MONTHLY_SLUGS.items():
        if key == slug:
            return mira_worker_room(base)
    if key == "enterprise":
        return 50
    if key == "free":
        return 1
    return 1


def public_bundles() -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for key in BUNDLE_ORDER:
        selected = BUNDLES[key]
        rows.append(
            {
                "id": selected.id,
                "name": selected.name,
                "base_tier": selected.base_tier,
                "monthly_usd": selected.monthly_usd,
                "monthly_inr": selected.monthly_inr,
                "annual_usd": selected.annual_usd,
                "annual_inr": selected.annual_inr,
                "badge": selected.badge,
                "positioning": selected.positioning,
                "features": list(selected.features),
                "mira_included": selected.mira_included,
                "dedicated_fleet": selected.dedicated_fleet,
                "mira_add_on_usd": MIRA_BUNDLE_USD,
            }
        )
    return rows


def referral_rewards() -> list[dict[str, Any]]:
    return [
        {
            "milestone": milestone,
            "tier": reward,
            "tier_name": tier(reward).name,
            "days": REFERRAL_REWARD_DAYS,
        }
        for milestone, reward in sorted(REFERRAL_REWARDS.items())
    ]


def feature_locks(name: str) -> dict[str, bool]:
    """Explicit commercial locks shared by the pricing page and plan payloads."""
    selected = tier(name)
    return {
        "conditional_auto_approve": selected.conditional_auto_approve,
        "instant_delivery": selected.instant_delivery,
        "multi_approver_routing": selected.multi_approver_routing,
        "mobile_channels": selected.mobile_channels,
        "compliance_exports": selected.compliance_exports,
        "white_label": selected.white_label,
        "sso_saml": selected.sso_saml,
        "siem_streaming": selected.siem_streaming,
        "escrow_bundles": selected.escrow_bundles,
        "affect_engine": selected.affect_engine,
        "robotics_bus": selected.robotics_bus,
        "autonomous_agents": selected.autonomous_agents,
    }


def limits(name: str) -> dict[str, Any]:
    selected = tier(name)
    return {
        "tier": selected.id,
        "name": selected.name,
        "approvals_per_month": selected.approvals_per_month,
        "log_retention_days": selected.log_retention_days,
        "approvers": selected.approvers,
        "channels": list(selected.channels),
        "spend_caps": selected.spend_caps,
        "conditional_rules": selected.conditional_rules,
        "positioning": selected.positioning,
        "features": list(selected.features),
        "locks": feature_locks(selected.id),
    }


def default_plan(org_id: str, *, trial_days: int = TRIAL_DAYS, created_at: str | None = None) -> dict[str, Any]:
    """New organizations get a 14-day Pro Guardrails reverse trial."""
    created = parse(created_at) or utcnow()
    return {
        "org_id": str(org_id)[:120],
        "tier": "free",
        "status": "trial",
        "trial_tier": "pro",
        "trial_ends_at": iso(created + timedelta(days=max(0, trial_days))),
        "plan_expires_at": "",
        "quota_reset_at": "",
        "checkout_id": "",
        "customer_ref": "",
        "created_at": iso(created),
        "updated_at": iso(created),
    }


def effective_tier(plan: dict[str, Any] | None, *, now: datetime | None = None) -> str:
    if not plan:
        return "free"
    current = now or utcnow()
    if plan.get("status") == "trial":
        ends = parse(plan.get("trial_ends_at"))
        if ends and ends > current:
            return str(plan.get("trial_tier") or "pro")
    paid = str(plan.get("tier") or "free")
    if plan.get("status") in {"active", "trial"} and paid in TIERS:
        expiry = parse(plan.get("plan_expires_at"))
        if expiry and expiry <= current:
            return "free"
        return paid
    return "free"


def trial_days_left(plan: dict[str, Any] | None, *, now: datetime | None = None) -> int:
    if not plan or plan.get("status") != "trial":
        return 0
    ends = parse(plan.get("trial_ends_at"))
    if not ends:
        return 0
    return max(0, (ends - (now or utcnow())).days)


def usage_state(plan: dict[str, Any] | None, used: int, *, now: datetime | None = None) -> dict[str, Any]:
    selected = tier(effective_tier(plan, now=now))
    limit = selected.approvals_per_month
    state = "ok"
    if limit is not None and used >= limit:
        state = "over"
    elif limit is not None and used >= int(limit * 0.85):
        state = "near"
    return {
        "used": max(0, int(used)),
        "limit": limit,
        "remaining": None if limit is None else max(0, limit - used),
        "state": state,
        "tier": selected.id,
        "trial_days_left": trial_days_left(plan, now=now),
    }


MIRA_BUNDLE_SLUG: dict[str, str] = {
    "plus": "plus_mira",
    "pro": "pro_mira",
    "enterprise": "enterprise_mira_fleet",
}


def mira_summary(name: str) -> dict[str, Any]:
    """Display-safe Mira metadata layered on a core tier without changing it."""
    key = canonical_slug(name)
    base = key if key in TIERS else "free"
    included = mira_included(key)
    add_on = MIRA_BUNDLE_USD if base in {"plus", "pro"} else 0
    daily_seconds: int | None
    if base == "free":
        daily_seconds = MIRA_FREE_DAILY_SECONDS
    else:
        daily_seconds = None
    return {
        "included": included,
        "free_trial_seconds_per_day": daily_seconds,
        "workers": mira_worker_room(key),
        "add_on_usd": add_on,
        "bundle_slug": MIRA_BUNDLE_SLUG.get(base, ""),
        "bundle_usd": (
            TIERS[base].monthly_usd + add_on if base in {"plus", "pro"} else None
        ),
    }


def holiday_monthly_price(name: str) -> int | None:
    key = canonical_slug(name)
    # direct monthly holiday slug
    for base, slug in HOLIDAY_MONTHLY_SLUGS.items():
        if key == slug:
            return HOLIDAY_MONTHLY_USD.get(base)
    # base slug lookup
    return HOLIDAY_MONTHLY_USD.get(key)


def public_holiday_offers() -> dict[str, Any]:
    return {
        "name": HOLIDAY_SALE_NAME,
        "valid_through": HOLIDAY_SALE_END,
        "monthly_discount_label": "40% Off For Life",
        "annual_bonus_label": "2 Months Free on annual billing",
        "monthly": [
            {
                "slug": HOLIDAY_MONTHLY_SLUGS["plus"],
                "base": "plus",
                "name": "Grant Plus",
                "price_usd": HOLIDAY_MONTHLY_USD["plus"],
                "regular_usd": TIERS["plus"].monthly_usd,
            },
            {
                "slug": HOLIDAY_MONTHLY_SLUGS["plus_mira"],
                "base": "plus_mira",
                "name": "Plus + Mira",
                "price_usd": HOLIDAY_MONTHLY_USD["plus_mira"],
                "regular_usd": BUNDLES["plus_mira"].monthly_usd,
            },
            {
                "slug": HOLIDAY_MONTHLY_SLUGS["pro"],
                "base": "pro",
                "name": "Grant Pro",
                "price_usd": HOLIDAY_MONTHLY_USD["pro"],
                "regular_usd": TIERS["pro"].monthly_usd,
            },
            {
                "slug": HOLIDAY_MONTHLY_SLUGS["pro_mira"],
                "base": "pro_mira",
                "name": "Pro + Mira",
                "price_usd": HOLIDAY_MONTHLY_USD["pro_mira"],
                "regular_usd": BUNDLES["pro_mira"].monthly_usd,
            },
        ],
        "annual": [HOLIDAY_ANNUAL_OFFERS["enterprise_mira_holiday_annual"], HOLIDAY_ANNUAL_OFFERS["pro_mira_holiday_annual"]],
        "referral_unlock": {
            "milestone": REFERRAL_ANNUAL_UNLOCK_COUNT,
            "slug": REFERRAL_ANNUAL_UNLOCK_SLUG,
            "name": "Enterprise + Mira",
            "amount_usd": REFERRAL_ANNUAL_UNLOCK_USD,
            "label": "$150 / year",
        },
    }


def public_pricing() -> list[dict[str, Any]]:
    rows = []
    for key in ORDER:
        selected = TIERS[key]
        rows.append(
            {
                "id": selected.id,
                "name": selected.name,
                "monthly_usd": selected.monthly_usd,
                "annual_usd": selected.annual_usd,
                "monthly_inr": selected.monthly_inr,
                "annual_inr": selected.annual_inr,
                "approvals_per_month": selected.approvals_per_month,
                "log_retention_days": selected.log_retention_days,
                "approvers": selected.approvers,
                "channels": list(selected.channels),
                "spend_caps": selected.spend_caps,
                "conditional_rules": selected.conditional_rules,
                "badge": selected.badge,
                "positioning": selected.positioning,
                "features": list(selected.features),
                "locks": feature_locks(selected.id),
                "mira": mira_summary(selected.id),
            }
        )
    return rows
