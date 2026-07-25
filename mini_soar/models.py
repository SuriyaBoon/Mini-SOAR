"""Validation and deterministic identity helpers."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any


SUPPORTED_KINDS = {"brute_force", "privilege_escalation", "malware"}
SEVERITIES = {"low", "medium", "high", "critical"}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def normalize_alert(payload: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ValueError("alert payload must be a JSON object")

    required = ("source", "source_event_id", "kind", "severity", "detected_at", "asset_id")
    missing = [name for name in required if not str(payload.get(name, "")).strip()]
    if missing:
        raise ValueError(f"alert missing required fields: {', '.join(missing)}")

    kind = str(payload["kind"]).strip().lower()
    severity = str(payload["severity"]).strip().lower()
    if severity not in SEVERITIES:
        raise ValueError(f"unsupported severity: {severity}")

    detected_at = str(payload["detected_at"]).strip()
    try:
        parsed_detected_at = datetime.fromisoformat(detected_at.replace("Z", "+00:00"))
    except ValueError as error:
        raise ValueError("detected_at must be an ISO-8601 timestamp") from error
    if parsed_detected_at.tzinfo is None:
        raise ValueError("detected_at must include a timezone")

    environment = str(payload.get("environment", "synthetic-lab")).strip().lower()
    if environment != "synthetic-lab":
        raise PermissionError("only environment=synthetic-lab is allowed")

    risk_owner = str(payload.get("risk_owner", "asset-owner-01")).strip()
    if not risk_owner:
        raise ValueError("risk_owner must not be empty")

    normalized = {
        "source": str(payload["source"]).strip().lower(),
        "source_event_id": str(payload["source_event_id"]).strip(),
        "kind": kind,
        "severity": severity,
        "detected_at": detected_at,
        "asset_id": str(payload["asset_id"]).strip(),
        "account": str(payload.get("account", "")).strip() or None,
        "source_ip": str(payload.get("source_ip", "")).strip() or None,
        "message": str(payload.get("message", "")).strip() or kind.replace("_", " ").title(),
        "evidence_ref": str(payload.get("evidence_ref", "")).strip() or None,
        "environment": environment,
        "risk_owner": risk_owner,
    }

    identity_fields = {
        key: normalized[key]
        for key in ("source", "source_event_id", "kind", "asset_id", "account", "source_ip")
    }
    identity_hash = sha256_text(canonical_json(identity_fields))
    normalized["identity_hash"] = identity_hash
    normalized["alert_id"] = "ALT-" + identity_hash[:16].upper()
    normalized["payload_hash"] = sha256_text(canonical_json(payload))
    normalized["supported"] = kind in SUPPORTED_KINDS
    return normalized


def finding_id(identity_hash: str) -> str:
    return "FND-" + identity_hash[:16].upper()


def action_hash(
    finding: dict[str, Any], playbook: dict[str, Any], alert: dict[str, Any]
) -> str:
    material = {
        "finding_id": finding["finding_id"],
        "playbook_id": playbook["playbook_id"],
        "version": playbook["version"],
        "actions": playbook["actions"],
        "alert_id": alert["alert_id"],
        "asset_id": alert["asset_id"],
        "account": alert["account"],
        "environment": "synthetic-lab",
        "mode": "dry-run",
    }
    return sha256_text(canonical_json(material))
