"""Governed Mini-SOAR workflow service."""

from __future__ import annotations

import json
import unicodedata
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .adapters import get_adapter
from .models import action_hash, canonical_json, finding_id, normalize_alert, sha256_text, utc_now
from .playbooks import get_playbook, match_playbook
from .store import WorkflowStore


SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
# Concept-only demo identities. This removes caller-selected roles from the CLI,
# but it is not a replacement for authenticated production RBAC.
CONCEPT_ACTOR_ROLES = {
    "approver-01": ("security_responder", "security_manager"),
    "proof-approver": ("security_responder", "security_manager"),
    "approver": ("security_responder",),
}
# Every closed finding must have produced the full simulated response lifecycle before
# its evidence package may be written.
REQUIRED_EVIDENCE_EVENTS = {
    "alert_received",
    "finding_created",
    "approval_approved",
    "plan_created",
    "response_started",
    "response_completed",
    "verification_passed",
    "finding_closed",
}


class MiniSoarService:
    def __init__(self, db_path: str) -> None:
        self.store = WorkflowStore(db_path)

    @staticmethod
    def _canonical_actor(actor: str) -> str:
        if not isinstance(actor, str):
            raise ValueError("actor must be a string")
        canonical = unicodedata.normalize("NFKC", actor).strip().casefold()
        if not canonical:
            raise ValueError("actor must not be empty")
        return canonical

    @staticmethod
    def _require_status(finding: dict[str, Any], allowed: set[str]) -> None:
        if finding["status"] not in allowed:
            expected = ", ".join(sorted(allowed))
            raise RuntimeError(
                f"finding {finding['finding_id']} is {finding['status']}; expected {expected}"
            )

    @staticmethod
    def _resolve_concept_role(actor: str, allowed_roles: list[str]) -> str:
        for role in CONCEPT_ACTOR_ROLES.get(actor, ()):
            if role in allowed_roles:
                return role
        raise PermissionError(f"actor {actor} has no allowed concept role")

    def ingest(self, payload: dict[str, Any], actor: str = "detector-connector") -> dict[str, Any]:
        actor = self._canonical_actor(actor)
        alert = normalize_alert(payload)
        stored, created = self.store.insert_alert(alert)
        if not created:
            existing = self.store.get_finding_by_alert(stored["alert_id"])
            if stored["payload_hash"] != alert["payload_hash"]:
                self.store.append_audit(
                    "alert_identity_conflict", actor, "detection_source", existing["finding_id"],
                    {
                        "alert_id": stored["alert_id"],
                        "stored_payload_hash": stored["payload_hash"],
                        "received_payload_hash": alert["payload_hash"],
                    },
                )
                raise ValueError("alert identity conflict: payload changed for an existing alert")
            self.store.append_audit(
                "alert_replayed", actor, "detection_source", existing["finding_id"],
                {"alert_id": stored["alert_id"], "payload_hash": alert["payload_hash"]},
            )
            return {"created": False, "alert": stored, "finding": existing}

        playbook = match_playbook(alert["kind"])
        if playbook and SEVERITY_RANK[alert["severity"]] < SEVERITY_RANK[playbook["minimum_severity"]]:
            playbook = None
        fid = finding_id(alert["identity_hash"])
        status = "pending_approval" if playbook else "manual_review"
        finding = {
            "finding_id": fid,
            "alert_id": alert["alert_id"],
            "title": alert["message"],
            "risk_owner": alert["risk_owner"],
            "severity": alert["severity"],
            "status": status,
            "playbook_id": playbook["playbook_id"] if playbook else None,
            "playbook_version": playbook["version"] if playbook else None,
            "action_hash": action_hash({"finding_id": fid}, playbook, alert) if playbook else None,
        }
        self.store.insert_finding(finding)
        self.store.append_audit(
            "alert_received", actor, "detection_source", fid,
            {"alert_id": alert["alert_id"], "source": alert["source"], "simulated": True},
        )
        self.store.append_audit(
            "finding_created", "mini-soar", "system", fid,
            {"status": status, "playbook_id": finding["playbook_id"]},
        )
        if not playbook:
            self.store.append_audit(
                "manual_review_required", "mini-soar", "system", fid,
                {"reason": "no allowlisted playbook for alert kind"},
            )
        return {"created": True, "alert": alert, "finding": self.store.get_finding(fid)}

    def decide(
        self,
        finding_id_value: str,
        actor: str,
        decision: str,
        reason: str,
    ) -> dict[str, Any]:
        actor = self._canonical_actor(actor)
        if decision not in {"approved", "rejected"}:
            raise ValueError("decision must be approved or rejected")
        if not reason.strip():
            raise ValueError("approval reason is required")
        with self.store.transaction() as db:
            finding = self.store.get_finding(finding_id_value, db=db)
            self._require_status(finding, {"pending_approval"})
            if actor == self._canonical_actor(finding["risk_owner"]):
                raise PermissionError("risk owner cannot approve their own finding")

            playbook = get_playbook(finding["playbook_id"])
            role = self._resolve_concept_role(actor, playbook["allowed_roles"])
            alert = self.store.get_alert_for_finding(finding_id_value, db=db)
            current_hash = action_hash(finding, playbook, alert)
            if current_hash != finding["action_hash"]:
                raise RuntimeError("playbook action hash changed; reassessment is required")

            decided_at = datetime.now(timezone.utc)
            expires_at = decided_at + timedelta(minutes=playbook["approval_ttl_minutes"])
            approval_seed = f"{finding_id_value}|{actor}|{decision}|{decided_at.isoformat()}"
            record = {
                "approval_id": "APR-" + sha256_text(approval_seed)[:16].upper(),
                "finding_id": finding_id_value,
                "playbook_id": playbook["playbook_id"],
                "playbook_version": playbook["version"],
                "action_hash": current_hash,
                "actor_id": actor,
                "actor_role": role,
                "decision": decision,
                "reason": reason.strip(),
                "expires_at": expires_at.isoformat().replace("+00:00", "Z"),
                "decided_at": decided_at.isoformat().replace("+00:00", "Z"),
            }
            self.store.insert_approval(record, db=db)
            new_status = "approved" if decision == "approved" else "rejected"
            self.store.update_finding(
                finding_id_value, new_status, expected_status="pending_approval", db=db
            )
            self.store.append_audit(
                f"approval_{decision}", actor, role, finding_id_value,
                {"approval_id": record["approval_id"], "action_hash": current_hash, "reason": reason},
                db=db,
            )
        return record

    def plan(self, finding_id_value: str, actor: str) -> dict[str, Any]:
        actor = self._canonical_actor(actor)
        with self.store.transaction() as db:
            finding = self.store.get_finding(finding_id_value, db=db)
            self._require_status(finding, {"approved"})
            approval = self.store.latest_approval(finding_id_value, db=db)
            if not approval or approval["decision"] != "approved":
                raise RuntimeError("an approved decision is required")
            if self._expired(approval["expires_at"]):
                raise RuntimeError("approval has expired")

            playbook = get_playbook(finding["playbook_id"])
            alert = self.store.get_alert_for_finding(finding_id_value, db=db)
            current_hash = action_hash(finding, playbook, alert)
            if approval["action_hash"] != current_hash or finding["action_hash"] != current_hash:
                raise RuntimeError("approval does not match the current response plan")
            plan_id = "PLN-" + current_hash[:16].upper()
            plan = {
                "plan_id": plan_id,
                "finding_id": finding_id_value,
                "playbook_id": playbook["playbook_id"],
                "playbook_version": playbook["version"],
                "action_hash": current_hash,
                "actions": playbook["actions"],
                "mode": "dry-run",
                "environment": "synthetic-lab",
                "created_by": actor,
                "created_at": utc_now(),
            }
            self.store.insert_plan(plan, db=db)
            self.store.update_finding(finding_id_value, "planned", expected_status="approved", db=db)
            self.store.append_audit(
                "plan_created", actor, "soc_analyst", finding_id_value,
                {"plan_id": plan_id, "action_hash": current_hash, "mode": "dry-run"},
                db=db,
            )
        return plan

    def execute(self, finding_id_value: str, actor: str, dry_run: bool = True) -> list[dict[str, Any]]:
        actor = self._canonical_actor(actor)
        if not dry_run:
            raise RuntimeError("live execution is not implemented; Mini-SOAR is concept-only")
        finding = self.store.get_finding(finding_id_value)
        self._require_status(finding, {"planned"})
        plan = self.store.get_plan(finding_id_value)
        approval = self.store.latest_approval(finding_id_value)
        if not approval or self._expired(approval["expires_at"]):
            raise RuntimeError("a current approved decision is required for execution")
        if approval["action_hash"] != plan["action_hash"]:
            raise RuntimeError("approval and plan action hashes do not match")

        existing = {(item["adapter"], item["action_type"]): item for item in self.store.action_results(finding_id_value)}
        alert = self.store.get_alert_for_finding(finding_id_value)
        context = {
            "finding_id": finding_id_value,
            "title": finding["title"],
            "account": alert["account"],
            "asset_id": alert["asset_id"],
        }
        self.store.append_audit(
            "response_started", actor, "response_worker", finding_id_value,
            {"plan_id": plan["plan_id"], "mode": "dry-run", "simulated": True},
        )
        results: list[dict[str, Any]] = []
        for index, action in enumerate(plan["actions"], start=1):
            key = (action["adapter"], action["type"])
            if key in existing:
                results.append(existing[key])
                continue
            try:
                adapter = get_adapter(action["adapter"])
                before, after = adapter.execute(self.store, context)
            except Exception as error:
                self.store.update_finding(finding_id_value, "manual_review")
                self.store.append_audit(
                    "mock_action_failed", actor, "response_worker", finding_id_value,
                    {"adapter": action["adapter"], "action_type": action["type"], "error": str(error)},
                )
                raise RuntimeError(f"response action failed: {action['adapter']}") from error
            result_seed = f"{plan['plan_id']}|{action['adapter']}|{action['type']}"
            result = {
                "result_id": "RES-" + sha256_text(result_seed)[:16].upper(),
                "plan_id": plan["plan_id"],
                "finding_id": finding_id_value,
                "adapter": action["adapter"],
                "action_type": action["type"],
                "simulated": True,
                "before_state": before,
                "after_state": after,
                "status": "success",
                "actor_id": actor,
                "created_at": utc_now(),
                "step": index,
            }
            self.store.insert_action_result(result)
            results.append(result)
            self.store.append_audit(
                "mock_action_completed", actor, "response_worker", finding_id_value,
                {"adapter": action["adapter"], "result_id": result["result_id"], "simulated": True},
            )

        self.store.update_finding(finding_id_value, "pending_verification", executor_id=actor)
        self.store.append_audit(
            "response_completed", actor, "response_worker", finding_id_value,
            {"plan_id": plan["plan_id"], "result_count": len(results), "simulated": True},
        )
        return self.store.action_results(finding_id_value)

    def verify(
        self,
        finding_id_value: str,
        actor: str,
        passed: bool | None = None,
        notes: str = "",
    ) -> dict[str, Any]:
        actor = self._canonical_actor(actor)
        with self.store.transaction() as db:
            finding = self.store.get_finding(finding_id_value, db=db)
            self._require_status(finding, {"pending_verification"})
            if finding["executor_id"] and actor == self._canonical_actor(finding["executor_id"]):
                raise PermissionError("response worker cannot verify their own action")
            alert = self.store.get_alert_for_finding(finding_id_value, db=db)
            results = self.store.action_results(finding_id_value, db=db)
            plan = self.store.get_plan(finding_id_value, db=db)
            expected_actions = [(item["adapter"], item["type"]) for item in plan["actions"]]
            actual_actions = [(item["adapter"], item["action_type"]) for item in results]
            checks = {
                "has_results": bool(results),
                "all_simulated": bool(results) and all(item["simulated"] for item in results),
                "all_success": bool(results) and all(item["status"] == "success" for item in results),
                "result_actions_match_plan": sorted(actual_actions) == sorted(expected_actions),
            }
            if alert["kind"] == "brute_force":
                checks["account_disabled_in_mock_store"] = bool(alert["account"]) and not self.store.mock_account(alert["account"], db=db)["enabled"]
            elif alert["kind"] == "malware":
                checks["host_isolated_in_mock_store"] = self.store.mock_asset(alert["asset_id"], db=db)["network_state"] == "isolated"
            elif alert["kind"] == "privilege_escalation":
                checks["mock_ticket_created"] = any(item["action_type"] == "create_ticket" for item in results)

            calculated = all(checks.values())
            final_passed = calculated if passed is None else bool(passed and calculated)
            seed = f"{finding_id_value}|{actor}|{utc_now()}"
            record = {
                "verification_id": "VER-" + sha256_text(seed)[:16].upper(),
                "finding_id": finding_id_value,
                "verifier_id": actor,
                "passed": final_passed,
                "checks": checks,
                "notes": notes or ("all simulated post-conditions passed" if final_passed else "verification failed"),
                "verified_at": utc_now(),
            }
            self.store.insert_verification(record, db=db)
            self.store.update_finding(
                finding_id_value,
                "verified" if final_passed else "manual_review",
                expected_status="pending_verification",
                db=db,
            )
            self.store.append_audit(
                "verification_passed" if final_passed else "verification_failed",
                actor, "verifier", finding_id_value,
                {"verification_id": record["verification_id"], "checks": checks},
                db=db,
            )
        return record

    def close(self, finding_id_value: str, actor: str, reason: str) -> dict[str, Any]:
        actor = self._canonical_actor(actor)
        if not reason.strip():
            raise ValueError("closure reason is required")
        with self.store.transaction() as db:
            finding = self.store.get_finding(finding_id_value, db=db)
            self._require_status(finding, {"verified"})
            verification = self.store.latest_verification(finding_id_value, db=db)
            if not verification or not verification["passed"]:
                raise RuntimeError("a successful verification is required before closure")
            if actor != self._canonical_actor(verification["verifier_id"]):
                raise PermissionError("only the successful verifier can close the finding")
            audit_valid, audit_message = self.store.verify_audit()
            if not audit_valid:
                raise RuntimeError(audit_message)
            self.store.update_finding(finding_id_value, "closed", expected_status="verified", db=db)
            self.store.close_ticket(finding_id_value, db=db)
            self.store.append_audit(
                "finding_closed", actor, "verifier", finding_id_value, {"reason": reason.strip()},
                db=db,
            )
            closed = self.store.get_finding(finding_id_value, db=db)
        return closed

    def export_evidence(self, finding_id_value: str, output_dir: str) -> dict[str, Any]:
        snapshot = self.store.snapshot(finding_id_value)
        if snapshot["finding"]["status"] != "closed":
            raise RuntimeError("only closed findings can be exported as evidence")
        audit_valid, audit_message = self.store.verify_audit()
        if not audit_valid:
            raise RuntimeError(audit_message)
        observed_events = {event["event_type"] for event in snapshot["audit"]}
        if not snapshot["audit"] or not REQUIRED_EVIDENCE_EVENTS.issubset(observed_events):
            raise RuntimeError(
                f"audit chain invalid: missing lifecycle events for {finding_id_value}"
            )
        target = Path(output_dir)
        target.mkdir(parents=True, exist_ok=True)
        files = {
            "alert.json": snapshot["alert"],
            "finding.json": snapshot["finding"],
            "approval.json": snapshot["approval"],
            "response-plan.json": snapshot["plan"],
            "action-results.json": snapshot["action_results"],
            "verification.json": snapshot["verification"],
            "ticket.json": snapshot["ticket"],
            "audit-events.json": snapshot["audit"],
        }
        checksums = []
        for name, content in files.items():
            encoded = json.dumps(content, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
            (target / name).write_bytes(encoded.encode("utf-8"))
            checksums.append(f"{sha256_text(encoded)}  {name}")
        manifest = "\n".join(sorted(checksums)) + "\n"
        (target / "SHA256SUMS.txt").write_bytes(manifest.encode("utf-8"))
        manifest_sha256 = sha256_text(manifest)
        return {
            "finding_id": finding_id_value,
            "output_dir": str(target),
            "files": sorted([*files, "SHA256SUMS.txt"]),
            "manifest_sha256": manifest_sha256,
        }

    @staticmethod
    def _expired(value: str) -> bool:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed <= datetime.now(timezone.utc)
