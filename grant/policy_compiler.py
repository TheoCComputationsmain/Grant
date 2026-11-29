"""Deterministic, zero-network policy and schema self-study for Grant.

The compiler reads only machine-authored schemas and aggregate decision counts.
It never reads tool arguments, prompts, emails, agent roles, or any other raw
customer material. Every result is derived from a fixed algorithm so two
processes with the same inputs produce the same caps and repair directives.

The target budget is strictly under 5 ms: this module uses only the standard
library, walks a bounded portion of the document, and performs no I/O.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
import time
from collections.abc import Mapping, Sequence
from typing import Any

MAX_DEPTH = 12
MAX_NODES = 400
MAX_NUMERIC_FIELDS = 24

_AMOUNT_KEY = re.compile(
    r"(amount|spend|cost|price|total|budget|value|currency|velocity|rate|limit|count|quantity)",
    re.IGNORECASE,
)
_VELOCITY_KEY = re.compile(r"(velocity|rate|per_?(hour|day|minute)|frequency|count|quantity)", re.IGNORECASE)
_SAFE_KEYS = frozenset(
    {
        "type",
        "format",
        "minimum",
        "maximum",
        "exclusiveMinimum",
        "exclusiveMaximum",
        "multipleOf",
        "minLength",
        "maxLength",
        "minItems",
        "maxItems",
        "enum",
        "const",
        "default",
        "required",
        "additionalProperties",
        "readOnly",
        "writeOnly",
        "description",
        "title",
    }
)


def _number(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    number = float(value)
    if not math.isfinite(number):
        return None
    return number


def _slug(value: Any) -> str:
    text = re.sub(r"[^a-z0-9_.-]+", "_", str(value or "").strip().lower())
    return text[:80] or "field"


def _history_counts(history: Mapping[str, Any] | None) -> tuple[int, int]:
    if not isinstance(history, Mapping):
        return 0, 0
    approvals = _number(history.get("approvals")) or 0
    rejections = _number(history.get("rejections")) or 0
    return max(0, int(approvals)), max(0, int(rejections))


def inspect_schema(schema: Mapping[str, Any] | None) -> dict[str, Any]:
    """Collect safe numeric bounds from a JSON Schema / OpenAPI tool schema.

    Only property names and numeric limits are retained. Descriptions and
    example values are deliberately ignored because they can contain PII.
    """
    if not isinstance(schema, Mapping):
        return {"fields": [], "schema_fingerprint": "", "numeric_field_count": 0}

    fields: list[dict[str, Any]] = []
    seen: set[str] = set()
    nodes = 0

    def walk(node: Any, depth: int = 0, inherited_name: str = "") -> None:
        nonlocal nodes
        if depth > MAX_DEPTH or nodes >= MAX_NODES or len(fields) >= MAX_NUMERIC_FIELDS:
            return
        if isinstance(node, Mapping):
            nodes += 1
            for raw_key, value in node.items():
                key = str(raw_key)
                if key in {"properties", "$defs", "definitions"}:
                    walk(value, depth + 1, inherited_name)
                    continue
                if key == "items":
                    walk(value, depth + 1, inherited_name or "items")
                    continue
                if isinstance(value, Mapping):
                    walk(value, depth + 1, key)
                elif isinstance(value, Sequence) and not isinstance(value, (str, bytes)):
                    for item in list(value)[:16]:
                        walk(item, depth + 1, key)

            declared = node.get("type")
            types = {str(item) for item in declared} if isinstance(declared, Sequence) else {str(declared)}
            is_numeric = bool(types & {"number", "integer"}) or any(
                _number(node.get(name)) is not None
                for name in ("minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf")
            )
            name = str(node.get("title") or node.get("name") or inherited_name or "")
            if is_numeric and name:
                slug = _slug(name)
                if slug not in seen:
                    seen.add(slug)
                    field: dict[str, Any] = {"name": slug, "numeric": True}
                    for bound in (
                        "minimum",
                        "maximum",
                        "exclusiveMinimum",
                        "exclusiveMaximum",
                        "multipleOf",
                        "minItems",
                        "maxItems",
                        "minLength",
                        "maxLength",
                    ):
                        number = _number(node.get(bound))
                        if number is not None:
                            field[bound] = number
                    enum = node.get("enum")
                    if isinstance(enum, Sequence) and not isinstance(enum, (str, bytes)):
                        numbers = [item for item in (_number(entry) for entry in list(enum)[:16]) if item is not None]
                        if numbers:
                            field["enum_bounds"] = [min(numbers), max(numbers)]
                    fields.append(field)

    walk(schema)
    canonical = json.dumps(fields, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return {
        "fields": fields,
        "schema_fingerprint": hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:24],
        "numeric_field_count": len(fields),
    }


def _cap_for_field(field: Mapping[str, Any]) -> float | None:
    candidates = [
        _number(field.get("maximum")),
        _number(field.get("exclusiveMaximum")),
    ]
    enum_bounds = field.get("enum_bounds")
    if isinstance(enum_bounds, Sequence) and enum_bounds:
        candidates.append(_number(enum_bounds[-1]))
    limits = [value for value in candidates if value is not None and value >= 0]
    return min(limits) if limits else None


def recommend_caps(
    inspection: Mapping[str, Any],
    history: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Derive conservative spend and velocity caps from bounds + decision counts."""
    approvals, rejections = _history_counts(history)
    total = approvals + rejections
    rejection_rate = round(rejections / total, 3) if total else 0.0
    confidence = round(total / (total + 20.0), 3)

    spend_caps: list[float] = []
    velocity_caps: list[float] = []
    for field in inspection.get("fields", []) if isinstance(inspection.get("fields"), list) else []:
        if not isinstance(field, Mapping):
            continue
        cap = _cap_for_field(field)
        if cap is None:
            continue
        name = str(field.get("name", ""))
        if _VELOCITY_KEY.search(name):
            velocity_caps.append(cap)
        elif _AMOUNT_KEY.search(name):
            spend_caps.append(cap)

    # A higher historical rejection rate lowers the auto-approve envelope.
    risk_factor = 1.0 - (0.5 * rejection_rate)
    default_spend = 100.0
    default_velocity = 20.0
    schema_spend = min(spend_caps) if spend_caps else default_spend
    schema_velocity = min(velocity_caps) if velocity_caps else default_velocity
    spend_cap = round(max(1.0, min(schema_spend, default_spend) * risk_factor), 2)
    velocity_cap = max(1, int(min(schema_velocity, default_velocity) * risk_factor))

    # More observed approvals widen the envelope slightly, but never above the
    # schema maximum or the hard default.
    if approvals >= 20:
        spend_cap = round(min(schema_spend, default_spend, spend_cap * 1.1), 2)
        velocity_cap = min(int(schema_velocity), 20, velocity_cap + 1)

    return {
        "max_spend_per_action": spend_cap,
        "max_actions_per_hour": velocity_cap,
        "rejection_rate": rejection_rate,
        "sample_size": total,
        "confidence": confidence,
    }


def repair_directives(
    inspection: Mapping[str, Any],
    caps: Mapping[str, Any],
    *,
    reason: str = "policy_recommendation",
) -> list[dict[str, Any]]:
    """Return a machine-readable auto-repair blueprint with no raw values."""
    safe_reason = _slug(reason)[:60]
    directives = [
        {
            "id": "cap_spend",
            "action": "set_max_spend",
            "value": caps.get("max_spend_per_action", 100.0),
            "reason": safe_reason,
        },
        {
            "id": "cap_velocity",
            "action": "set_max_actions_per_hour",
            "value": caps.get("max_actions_per_hour", 20),
            "reason": safe_reason,
        },
        {
            "id": "require_human",
            "action": "escalate_above_cap",
            "value": True,
            "reason": safe_reason,
        },
    ]
    fields = inspection.get("fields", []) if isinstance(inspection.get("fields"), list) else []
    if fields:
        directives.append(
            {
                "id": "schema_bounds",
                "action": "validate_numeric_bounds",
                "value": min(24, len(fields)),
                "reason": safe_reason,
            }
        )
    return directives


def compile_policy(
    schema: Mapping[str, Any] | None,
    history: Mapping[str, Any] | None = None,
    *,
    workspace: str = "",
    reason: str = "policy_recommendation",
) -> dict[str, Any]:
    """Compile one deterministic policy recommendation in under 5 ms."""
    started = time.perf_counter()
    inspection = inspect_schema(schema)
    caps = recommend_caps(inspection, history)
    plan = repair_directives(inspection, caps, reason=reason)
    elapsed_ms = round((time.perf_counter() - started) * 1000, 3)
    material = json.dumps(
        {
            "workspace": _slug(workspace),
            "fingerprint": inspection["schema_fingerprint"],
            "caps": caps,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return {
        "policy_id": "pol_" + hashlib.sha256(material.encode("utf-8")).hexdigest()[:16],
        "workspace": _slug(workspace),
        "schema_fingerprint": inspection["schema_fingerprint"],
        "numeric_fields": inspection["numeric_field_count"],
        "caps": caps,
        "repair_plan": plan,
        "compile_ms": elapsed_ms,
        "deterministic": True,
    }
