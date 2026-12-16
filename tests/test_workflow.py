from __future__ import annotations

import hashlib
import json
import sqlite3
import tempfile
import threading
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from mini_soar.models import canonical_json, sha256_text
from mini_soar.service import MiniSoarService


def alert(kind: str = "brute_force", event_id: str = "EVT-1") -> dict:
    payload = {
        "source": "logwatcher",
        "source_event_id": event_id,
        "kind": kind,
        "severity": "critical" if kind != "brute_force" else "high",
        "detected_at": "2026-07-22T10:00:00Z",
        "asset_id": "WIN-DC01",
        "account": "alice",
        "source_ip": "203.0.113.45",
        "message": f"Synthetic {kind} alert",
        "environment": "synthetic-lab",
        "risk_owner": "asset-owner-01",
    }
    if kind == "malware":
        payload["asset_id"] = "WIN-WS02"
    return payload


class MiniSoarWorkflowTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.db = self.root / "mini-soar.db"
        self.service = MiniSoarService(str(self.db))

    def tearDown(self) -> None:
        self.temp.cleanup()

    def ingest(self, kind: str = "brute_force", event_id: str = "EVT-1") -> str:
        result = self.service.ingest(alert(kind, event_id))
        return result["finding"]["finding_id"]

    def approve_plan_execute(self, finding_id: str) -> None:
        self.service.decide(
            finding_id, "approver-01", "approved", "Approved synthetic response"
        )
        self.service.plan(finding_id, "analyst-01")
        self.service.execute(finding_id, "worker-01", dry_run=True)

    def test_complete_brute_force_lifecycle(self) -> None:
        finding_id = self.ingest()
        self.approve_plan_execute(finding_id)
        verification = self.service.verify(finding_id, "verifier-01")
        closed = self.service.close(finding_id, "verifier-01", "Checks passed")

        self.assertTrue(verification["passed"])
        self.assertEqual(closed["status"], "closed")
        self.assertFalse(self.service.store.mock_account("alice")["enabled"])
        snapshot = self.service.store.snapshot(finding_id)
        self.assertEqual(snapshot["ticket"]["status"], "closed")
        self.assertTrue(all(item["simulated"] for item in snapshot["action_results"]))

    def test_replay_returns_existing_finding_without_second_action(self) -> None:
        first = self.service.ingest(alert())
        second = self.service.ingest(alert())
        self.assertTrue(first["created"])
        self.assertFalse(second["created"])
        self.assertEqual(first["finding"]["finding_id"], second["finding"]["finding_id"])
        self.assertTrue(second["alert"]["supported"])

    def test_changed_payload_with_same_identity_is_rejected(self) -> None:
        self.service.ingest(alert())
        changed = alert()
        changed["severity"] = "critical"
        with self.assertRaisesRegex(ValueError, "identity conflict"):
            self.service.ingest(changed)

    def test_unknown_kind_routes_to_manual_review(self) -> None:
        result = self.service.ingest(alert("unknown_kind"))
        self.assertEqual(result["finding"]["status"], "manual_review")
        with self.assertRaises(RuntimeError):
            self.service.plan(result["finding"]["finding_id"], "analyst-01")

    def test_low_severity_alert_routes_to_manual_review(self) -> None:
        payload = alert()
        payload["severity"] = "medium"
        result = self.service.ingest(payload)
        self.assertEqual(result["finding"]["status"], "manual_review")

    def test_non_synthetic_environment_is_rejected(self) -> None:
        payload = alert()
        payload["environment"] = "production"
        with self.assertRaises(PermissionError):
            self.service.ingest(payload)

    def test_invalid_detected_at_is_rejected(self) -> None:
        payload = alert()
        payload["detected_at"] = "not-a-timestamp"
        with self.assertRaisesRegex(ValueError, "ISO-8601"):
            self.service.ingest(payload)

    def test_risk_owner_cannot_approve_own_finding(self) -> None:
        finding_id = self.ingest()
        with self.assertRaises(PermissionError):
            self.service.decide(
                finding_id, "asset-owner-01", "approved", "self approval"
            )

    def test_wrong_role_cannot_approve(self) -> None:
        finding_id = self.ingest("malware")
        with self.assertRaises(PermissionError):
            self.service.decide(
                finding_id, "approver", "approved", "wrong role"
            )

    def test_plan_requires_approval(self) -> None:
        finding_id = self.ingest()
        with self.assertRaises(RuntimeError):
            self.service.plan(finding_id, "analyst-01")

    def test_action_hash_change_invalidates_approval(self) -> None:
        finding_id = self.ingest()
        self.service.decide(
            finding_id, "approver-01", "approved", "safe"
        )
        with closing(sqlite3.connect(self.db)) as db:
            db.execute("UPDATE findings SET action_hash='changed' WHERE finding_id=?", (finding_id,))
            db.commit()
        with self.assertRaises(RuntimeError):
            self.service.plan(finding_id, "analyst-01")

    def test_expired_approval_blocks_planning(self) -> None:
        finding_id = self.ingest()
        self.service.decide(
            finding_id, "approver-01", "approved", "safe"
        )
        with closing(sqlite3.connect(self.db)) as db:
            db.execute(
                "UPDATE approvals SET expires_at='2020-01-01T00:00:00Z' WHERE finding_id=?",
                (finding_id,),
            )
            db.commit()
        with self.assertRaises(RuntimeError):
            self.service.plan(finding_id, "analyst-01")

    def test_live_execution_is_blocked(self) -> None:
        finding_id = self.ingest()
        self.service.decide(
            finding_id, "approver-01", "approved", "safe"
        )
        self.service.plan(finding_id, "analyst-01")
        with self.assertRaises(RuntimeError):
            self.service.execute(finding_id, "worker-01", dry_run=False)

    def test_executor_cannot_verify_own_action(self) -> None:
        finding_id = self.ingest()
        self.approve_plan_execute(finding_id)
        with self.assertRaises(PermissionError):
            self.service.verify(finding_id, "worker-01")

    def test_only_successful_verifier_can_close(self) -> None:
        finding_id = self.ingest()
        self.approve_plan_execute(finding_id)
        self.service.verify(finding_id, "verifier-01")
        with self.assertRaises(PermissionError):
            self.service.close(finding_id, "different-verifier", "should not close")

    def test_malware_playbook_isolates_only_mock_asset(self) -> None:
        finding_id = self.ingest("malware")
        self.approve_plan_execute(finding_id)
        result = self.service.verify(finding_id, "verifier-01")
        self.assertTrue(result["passed"])
        self.assertEqual(
            self.service.store.mock_asset("WIN-WS02")["network_state"], "isolated"
        )

    def test_privilege_escalation_creates_mock_ticket(self) -> None:
        finding_id = self.ingest("privilege_escalation")
        self.approve_plan_execute(finding_id)
        result = self.service.verify(finding_id, "verifier-01")
        self.assertTrue(result["checks"]["mock_ticket_created"])

    def test_evidence_package_uses_relative_manifest_names(self) -> None:
        finding_id = self.ingest()
        self.approve_plan_execute(finding_id)
        self.service.verify(finding_id, "verifier-01")
        self.service.close(finding_id, "verifier-01", "Checks passed")
        output = self.root / "evidence"
        result = self.service.export_evidence(finding_id, str(output))
        manifest = (output / "SHA256SUMS.txt").read_text(encoding="utf-8")
        self.assertIn("alert.json", manifest)
        self.assertNotIn(str(self.root), manifest)
        self.assertIn("SHA256SUMS.txt", result["files"])

    def test_evidence_manifest_matches_written_bytes(self) -> None:
        finding_id = self.ingest()
        self.approve_plan_execute(finding_id)
        self.service.verify(finding_id, "verifier-01")
        self.service.close(finding_id, "verifier-01", "Checks passed")
        output = self.root / "evidence-bytes"
        result = self.service.export_evidence(finding_id, str(output))
        manifest = (output / "SHA256SUMS.txt").read_text(encoding="utf-8")
        entries = [line.split("  ", 1) for line in manifest.splitlines() if line.strip()]
        self.assertTrue(entries)
        self.assertEqual(len(entries), len(result["files"]) - 1)
        for expected, name in entries:
            self.assertNotIn("\\", name)
            self.assertFalse(Path(name).is_absolute())
            digest = hashlib.sha256((output / name).read_bytes()).hexdigest()
            self.assertEqual(digest, expected, f"manifest hash mismatch for {name}")

    def test_exported_verification_uses_decoded_schema(self) -> None:
        finding_id = self.ingest()
        self.approve_plan_execute(finding_id)
        self.service.verify(finding_id, "verifier-01")
        self.service.close(finding_id, "verifier-01", "Checks passed")
        output = self.root / "evidence-schema"
        exported = self.service.export_evidence(finding_id, str(output))
        verification = json.loads((output / "verification.json").read_text(encoding="utf-8"))
        self.assertIsInstance(verification["passed"], bool)
        self.assertTrue(verification["passed"])
        self.assertIsInstance(verification["checks"], dict)
        self.assertTrue(verification["checks"]["all_success"])
        self.assertNotIn("checks_json", verification)
        self.assertIn("verification_id", verification)
        self.assertIn("verified_at", verification)
        alert_doc = json.loads((output / "alert.json").read_text(encoding="utf-8"))
        self.assertIs(alert_doc["supported"], True)
        self.assertEqual(exported["finding_id"], finding_id)
        on_disk_manifest = hashlib.sha256((output / "SHA256SUMS.txt").read_bytes()).hexdigest()
        self.assertEqual(exported["manifest_sha256"], on_disk_manifest)
        self.assertRegex(exported["manifest_sha256"], r"^[0-9a-f]{64}$")

    def test_audit_chain_detects_tampering(self) -> None:
        self.ingest()
        valid, _ = self.service.store.verify_audit()
        self.assertTrue(valid)
        with closing(sqlite3.connect(self.db)) as db:
            db.execute("UPDATE audit_events SET details_json='{}' WHERE sequence=1")
            db.commit()
        valid, message = self.service.store.verify_audit()
        self.assertFalse(valid)
        self.assertIn("invalid", message)

    def test_forced_verification_failure_prevents_closure(self) -> None:
        finding_id = self.ingest()
        self.approve_plan_execute(finding_id)
        verification = self.service.verify(finding_id, "verifier-01", passed=False)
        self.assertFalse(verification["passed"])
        with self.assertRaises(RuntimeError):
            self.service.close(finding_id, "verifier-01", "should not close")

    def test_empty_risk_owner_is_rejected(self) -> None:
        payload = alert()
        payload["risk_owner"] = ""
        with self.assertRaisesRegex(ValueError, "risk_owner"):
            self.service.ingest(payload)

    def test_timestamp_requires_timezone(self) -> None:
        payload = alert()
        payload["detected_at"] = "2026-07-22T10:00:00"
        with self.assertRaisesRegex(ValueError, "timezone"):
            self.service.ingest(payload)

    def test_failed_adapter_moves_finding_to_manual_review(self) -> None:
        finding_id = self.ingest()
        self.service.decide(finding_id, "approver-01", "approved", "safe")
        self.service.plan(finding_id, "analyst-01")
        with patch("mini_soar.service.get_adapter", side_effect=ValueError("adapter unavailable")):
            with self.assertRaisesRegex(RuntimeError, "response action failed"):
                self.service.execute(finding_id, "worker-01", dry_run=True)
        self.assertEqual(self.service.store.get_finding(finding_id)["status"], "manual_review")

    def test_pending_verification_cannot_execute_again(self) -> None:
        finding_id = self.ingest()
        self.approve_plan_execute(finding_id)
        with self.assertRaises(RuntimeError):
            self.service.execute(finding_id, "worker-02", dry_run=True)

    def test_export_requires_closed_valid_audit(self) -> None:
        finding_id = self.ingest()
        with self.assertRaisesRegex(RuntimeError, "closed"):
            self.service.export_evidence(finding_id, str(self.root / "evidence"))

        self.approve_plan_execute(finding_id)
        self.service.verify(finding_id, "verifier-01")
        self.service.close(finding_id, "verifier-01", "Checks passed")
        with closing(sqlite3.connect(self.db)) as db:
            db.execute("UPDATE audit_events SET details_json='{}' WHERE sequence=1")
            db.commit()
        with self.assertRaisesRegex(RuntimeError, "audit chain invalid"):
            self.service.export_evidence(finding_id, str(self.root / "evidence"))

    def test_case_variant_worker_cannot_verify_own_action(self) -> None:
        finding_id = self.ingest()
        self.approve_plan_execute(finding_id)
        for variant in ("WORKER-01", "  Worker-01  ", "ｗｏｒｋｅｒ-０１"):
            with self.subTest(actor=variant):
                with self.assertRaises(PermissionError):
                    self.service.verify(finding_id, variant)
        self.assertEqual(
            self.service.store.get_finding(finding_id)["status"], "pending_verification"
        )
        self.assertTrue(self.service.verify(finding_id, "verifier-01")["passed"])

    def test_case_variant_risk_owner_cannot_approve_and_owner_is_preserved(self) -> None:
        payload = alert()
        payload["risk_owner"] = "Approver-01"
        result = self.service.ingest(payload)
        finding_id = result["finding"]["finding_id"]

        with self.assertRaises(PermissionError):
            self.service.decide(finding_id, "approver-01", "approved", "self approval")
        with self.assertRaises(PermissionError):
            self.service.decide(finding_id, "  APPROVER-01 ", "rejected", "self rejection")

        stored_alert = self.service.store.get_alert_for_finding(finding_id)
        self.assertEqual(stored_alert["risk_owner"], "Approver-01")
        self.assertEqual(
            stored_alert["payload_hash"], sha256_text(canonical_json(payload))
        )
        self.assertEqual(
            self.service.store.get_finding(finding_id)["risk_owner"], "Approver-01"
        )
        self.assertEqual(
            self.service.store.get_finding(finding_id)["status"], "pending_approval"
        )

    def test_actor_identifiers_are_stored_canonically(self) -> None:
        finding_id = self.ingest("brute_force", "EVT-CANON")
        self.service.decide(finding_id, "Approver-01", "approved", "canonical approval")
        self.service.plan(finding_id, "Analyst-01")
        self.service.execute(finding_id, " Worker-01 ", dry_run=True)
        self.service.verify(finding_id, "Verifier-01")

        self.assertEqual(
            self.service.store.latest_approval(finding_id)["actor_id"], "approver-01"
        )
        self.assertEqual(self.service.store.get_plan(finding_id)["created_by"], "analyst-01")
        self.assertEqual(
            {item["actor_id"] for item in self.service.store.action_results(finding_id)},
            {"worker-01"},
        )
        self.assertEqual(
            self.service.store.get_finding(finding_id)["executor_id"], "worker-01"
        )
        self.assertEqual(
            self.service.store.latest_verification(finding_id)["verifier_id"], "verifier-01"
        )
        snapshot = self.service.store.snapshot(finding_id)
        self.assertNotIn("Worker-01", {event["actor_id"] for event in snapshot["audit"]})
        self.assertNotIn("Approver-01", {event["actor_id"] for event in snapshot["audit"]})

    def test_wiped_audit_events_block_closure(self) -> None:
        finding_id = self.ingest()
        self.approve_plan_execute(finding_id)
        self.service.verify(finding_id, "verifier-01")
        with closing(sqlite3.connect(self.db)) as db:
            db.execute("DELETE FROM audit_events")
            db.commit()

        valid, message = self.service.store.verify_audit()
        self.assertFalse(valid)
        self.assertIn("missing lifecycle events", message)
        with self.assertRaisesRegex(RuntimeError, "missing lifecycle events"):
            self.service.close(finding_id, "verifier-01", "should not close")
        self.assertEqual(self.service.store.get_finding(finding_id)["status"], "verified")

    def test_truncated_audit_tail_blocks_closure(self) -> None:
        finding_id = self.ingest()
        self.approve_plan_execute(finding_id)
        self.service.verify(finding_id, "verifier-01")
        with closing(sqlite3.connect(self.db)) as db:
            db.execute("DELETE FROM audit_events WHERE event_type='verification_passed'")
            db.commit()

        valid, message = self.service.store.verify_audit()
        self.assertFalse(valid)
        self.assertIn(f"missing lifecycle events for {finding_id}", message)
        with self.assertRaises(RuntimeError):
            self.service.close(finding_id, "verifier-01", "should not close")

    def test_truncated_audit_blocks_evidence_export(self) -> None:
        finding_id = self.ingest()
        self.approve_plan_execute(finding_id)
        self.service.verify(finding_id, "verifier-01")
        self.service.close(finding_id, "verifier-01", "Checks passed")
        output = self.root / "evidence-truncated"
        with closing(sqlite3.connect(self.db)) as db:
            db.execute("DELETE FROM audit_events WHERE event_type='finding_closed'")
            db.commit()

        with self.assertRaisesRegex(RuntimeError, "audit chain invalid"):
            self.service.export_evidence(finding_id, str(output))
        self.assertFalse(output.exists())

    def test_wiped_audit_blocks_evidence_export(self) -> None:
        finding_id = self.ingest()
        self.approve_plan_execute(finding_id)
        self.service.verify(finding_id, "verifier-01")
        self.service.close(finding_id, "verifier-01", "Checks passed")
        output = self.root / "evidence-wiped"
        with closing(sqlite3.connect(self.db)) as db:
            db.execute("DELETE FROM audit_events")
            db.commit()

        with self.assertRaisesRegex(RuntimeError, "audit chain invalid"):
            self.service.export_evidence(finding_id, str(output))
        self.assertFalse(output.exists())

    def test_concurrent_decisions_keep_single_terminal_state(self) -> None:
        finding_id = self.ingest()
        barrier = threading.Barrier(2)
        winners: list[str] = []
        errors: list[BaseException] = []

        def decide(decision: str) -> None:
            try:
                barrier.wait(timeout=10)
                self.service.decide(finding_id, "approver-01", decision, f"{decision} race")
                winners.append(decision)
            except BaseException as exc:  # noqa: BLE001 - asserted below
                errors.append(exc)

        threads = [
            threading.Thread(target=decide, args=(decision,))
            for decision in ("approved", "rejected")
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=60)

        self.assertEqual([thread.name for thread in threads if thread.is_alive()], [])
        self.assertEqual(len(winners), 1, errors)
        self.assertEqual(len(errors), 1)
        self.assertIsInstance(errors[0], RuntimeError)
        self.assertEqual(self.service.store.get_finding(finding_id)["status"], winners[0])
        with closing(sqlite3.connect(self.db)) as db:
            rows = db.execute(
                "SELECT decision FROM approvals WHERE finding_id=?", (finding_id,)
            ).fetchall()
        self.assertEqual([row[0] for row in rows], winners)

    def test_concurrent_verifications_keep_single_terminal_state(self) -> None:
        finding_id = self.ingest()
        self.approve_plan_execute(finding_id)
        barrier = threading.Barrier(2)
        winners: list[bool] = []
        errors: list[BaseException] = []

        def verify(passed: bool) -> None:
            try:
                barrier.wait(timeout=10)
                record = self.service.verify(finding_id, "verifier-01", passed=passed)
                winners.append(bool(record["passed"]))
            except BaseException as exc:  # noqa: BLE001 - asserted below
                errors.append(exc)

        threads = [
            threading.Thread(target=verify, args=(passed,)) for passed in (True, False)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=60)

        self.assertEqual([thread.name for thread in threads if thread.is_alive()], [])
        self.assertEqual(len(winners), 1, errors)
        self.assertEqual(len(errors), 1)
        self.assertIsInstance(errors[0], RuntimeError)
        expected_status = "verified" if winners[0] else "manual_review"
        self.assertEqual(
            self.service.store.get_finding(finding_id)["status"], expected_status
        )
        with closing(sqlite3.connect(self.db)) as db:
            rows = db.execute(
                "SELECT passed FROM verifications WHERE finding_id=?", (finding_id,)
            ).fetchall()
        self.assertEqual(len(rows), 1)
        self.assertEqual(bool(rows[0][0]), winners[0])


if __name__ == "__main__":
    unittest.main()
