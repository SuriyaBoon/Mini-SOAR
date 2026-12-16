from __future__ import annotations

import contextlib
import hashlib
import io
import json
import re
import sqlite3
import tempfile
import unittest
from pathlib import Path

from mini_soar import cli
from mini_soar.models import canonical_json, sha256_text

from contextlib import closing

REPO_ROOT = Path(__file__).resolve().parents[1]
SAMPLE_DATA = REPO_ROOT / "sample_data"


def run_cli(args: list[str]) -> tuple[int, object]:
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        code = cli.main(args)
    output = buffer.getvalue().strip()
    return code, json.loads(output) if output else {}


class CliTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temp = tempfile.TemporaryDirectory()
        self.addCleanup(self._temp.cleanup)
        self.temp_dir = Path(self._temp.name)
        self.db_path = self.temp_dir / "cli.db"

    def _ingest(self, sample: str = "brute-force-alert.json") -> str:
        _, payload = run_cli([
            "--db", str(self.db_path), "ingest", "--alert", str(SAMPLE_DATA / sample),
        ])
        return payload["finding"]["finding_id"]

    def test_init_creates_database(self) -> None:
        self.assertFalse(self.db_path.exists())

        code, payload = run_cli(["--db", str(self.db_path), "init"])

        self.assertEqual(code, 0)
        self.assertEqual(payload["status"], "initialized")
        self.assertEqual(payload["mode"], "concept-only")
        self.assertTrue(self.db_path.exists())

    def test_full_lifecycle_via_cli(self) -> None:
        _, ingested = run_cli([
            "--db", str(self.db_path), "ingest",
            "--alert", str(SAMPLE_DATA / "brute-force-alert.json"),
        ])
        finding_id = ingested["finding"]["finding_id"]
        self.assertEqual(ingested["finding"]["status"], "pending_approval")

        _, approval = run_cli([
            "--db", str(self.db_path), "approve", "--finding", finding_id,
            "--actor", "approver-01", "--reason", "Synthetic approval for CLI test",
        ])
        self.assertEqual(approval["decision"], "approved")

        _, plan = run_cli([
            "--db", str(self.db_path), "plan", "--finding", finding_id,
            "--actor", "analyst-01",
        ])
        self.assertTrue(plan["plan_id"].startswith("PLN-"))

        _, execution = run_cli([
            "--db", str(self.db_path), "execute", "--finding", finding_id,
            "--actor", "worker-01", "--dry-run",
        ])
        self.assertEqual(len(execution), 2)
        self.assertTrue(all(result["simulated"] for result in execution))

        _, verification = run_cli([
            "--db", str(self.db_path), "verify", "--finding", finding_id,
            "--actor", "verifier-01",
        ])
        self.assertTrue(verification["checks"]["all_success"])

        _, closed = run_cli([
            "--db", str(self.db_path), "close", "--finding", finding_id,
            "--actor", "verifier-01", "--reason", "All simulated checks passed",
        ])
        self.assertEqual(closed["status"], "closed")

        _, snapshot = run_cli([
            "--db", str(self.db_path), "show", "--finding", finding_id,
        ])
        self.assertEqual(snapshot["finding"]["status"], "closed")

        output_dir = self.temp_dir / "evidence"
        _, evidence = run_cli([
            "--db", str(self.db_path), "export-evidence", "--finding", finding_id,
            "--output", str(output_dir),
        ])
        self.assertIn("SHA256SUMS.txt", evidence["files"])
        self.assertTrue((output_dir / "SHA256SUMS.txt").is_file())
        self.assertEqual(evidence["finding_id"], finding_id)
        self.assertEqual(
            evidence["manifest_sha256"],
            hashlib.sha256((output_dir / "SHA256SUMS.txt").read_bytes()).hexdigest(),
        )
        for exported_file in output_dir.iterdir():
            self.assertNotIn(b"\r", exported_file.read_bytes(), f"CR byte in {exported_file.name}")

    def test_reject_marks_finding_rejected(self) -> None:
        finding_id = self._ingest()

        _, rejection = run_cli([
            "--db", str(self.db_path), "reject", "--finding", finding_id,
            "--actor", "approver-01", "--reason", "Synthetic rejection for CLI test",
        ])
        self.assertEqual(rejection["decision"], "rejected")

        _, snapshot = run_cli(["--db", str(self.db_path), "show", "--finding", finding_id])
        self.assertEqual(snapshot["finding"]["status"], "rejected")

    def test_audit_verify_exit_codes(self) -> None:
        finding_id = self._ingest()

        code, payload = run_cli(["--db", str(self.db_path), "audit-verify"])
        self.assertEqual(code, 0)
        self.assertTrue(payload["valid"])

        with closing(sqlite3.connect(str(self.db_path))) as db:
            db.execute(
                "UPDATE audit_events SET details_json='{\"tampered\": true}' "
                "WHERE finding_id=? AND event_type='finding_created'",
                (finding_id,),
            )
            db.commit()

        tampered_code, tampered = run_cli(["--db", str(self.db_path), "audit-verify"])
        self.assertEqual(tampered_code, 1)
        self.assertFalse(tampered["valid"])
        self.assertIn("audit chain invalid", tampered["message"])

    def test_execute_requires_dry_run_flag(self) -> None:
        finding_id = self._ingest()

        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as raised:
                cli.main([
                    "--db", str(self.db_path), "execute",
                    "--finding", finding_id, "--actor", "worker-01",
                ])

        self.assertEqual(raised.exception.code, 2)

    def test_demo_all_scenarios(self) -> None:
        samples = sorted(path.name for path in SAMPLE_DATA.glob("*.json"))
        self.assertEqual(
            samples,
            ["brute-force-alert.json", "malware-alert.json", "privilege-escalation-alert.json"],
        )

        for sample in samples:
            with self.subTest(sample=sample):
                db_path = self.temp_dir / f"demo-{sample}.db"
                output_dir = self.temp_dir / f"evidence-{sample}"
                code, payload = run_cli([
                    "--db", str(db_path), "demo",
                    "--alert", str(SAMPLE_DATA / sample),
                    "--output", str(output_dir),
                ])
                self.assertEqual(code, 0)
                self.assertEqual(payload["status"], "closed")
                self.assertTrue(payload["simulated"])
                self.assertTrue(payload["audit"]["valid"])
                self.assertEqual(
                    payload["evidence"]["manifest_sha256"],
                    hashlib.sha256((output_dir / "SHA256SUMS.txt").read_bytes()).hexdigest(),
                )
                alert_doc = json.loads((output_dir / "alert.json").read_text(encoding="utf-8"))
                finding_doc = json.loads((output_dir / "finding.json").read_text(encoding="utf-8"))
                verification_doc = json.loads(
                    (output_dir / "verification.json").read_text(encoding="utf-8")
                )
                self.assertIs(alert_doc["supported"], True)
                self.assertEqual(alert_doc["environment"], "synthetic-lab")
                source_payload = {
                    key: alert_doc[key]
                    for key in (
                        "source", "source_event_id", "kind", "severity", "detected_at",
                        "asset_id", "message", "environment", "risk_owner",
                    )
                }
                for optional_key in ("account", "source_ip", "evidence_ref"):
                    if alert_doc.get(optional_key) is not None:
                        source_payload[optional_key] = alert_doc[optional_key]
                self.assertEqual(
                    sha256_text(canonical_json(source_payload)), alert_doc["payload_hash"]
                )
                if alert_doc.get("evidence_ref") is not None:
                    self.assertRegex(
                        alert_doc["evidence_ref"],
                        re.compile(
                            r"^(?:urn:[^\s]+|(?:https|azblob|sample)://[A-Za-z0-9.-]+"
                            r"(?:[/?#][^\s]*)?)$"
                        ),
                    )
                self.assertEqual(finding_doc["alert_id"], alert_doc["alert_id"])
                self.assertEqual(finding_doc["title"], alert_doc["message"])
                self.assertEqual(finding_doc["risk_owner"], alert_doc["risk_owner"])
                self.assertEqual(finding_doc["severity"], alert_doc["severity"])
                self.assertIs(verification_doc["passed"], True)
                self.assertNotEqual(verification_doc["verifier_id"], finding_doc["executor_id"])

    def test_demo_rejects_reused_database(self) -> None:
        alert_path = str(SAMPLE_DATA / "brute-force-alert.json")
        run_cli([
            "--db", str(self.db_path), "demo", "--alert", alert_path,
            "--output", str(self.temp_dir / "evidence-first"),
        ])

        with self.assertRaisesRegex(RuntimeError, "use a fresh database"):
            run_cli([
                "--db", str(self.db_path), "demo", "--alert", alert_path,
                "--output", str(self.temp_dir / "evidence-second"),
            ])

        self.assertFalse((self.temp_dir / "evidence-second").exists())

    def test_audit_verify_detects_truncated_lifecycle_events(self) -> None:
        self._ingest()

        with closing(sqlite3.connect(str(self.db_path))) as db:
            db.execute("DELETE FROM audit_events WHERE event_type='finding_created'")
            db.commit()

        code, payload = run_cli(["--db", str(self.db_path), "audit-verify"])
        self.assertEqual(code, 1)
        self.assertFalse(payload["valid"])
        self.assertIn("missing lifecycle events", payload["message"])

    def test_case_variant_worker_cannot_verify_via_cli(self) -> None:
        finding_id = self._ingest()
        run_cli([
            "--db", str(self.db_path), "approve", "--finding", finding_id,
            "--actor", "approver-01", "--reason", "Synthetic approval for CLI test",
        ])
        run_cli([
            "--db", str(self.db_path), "plan", "--finding", finding_id,
            "--actor", "analyst-01",
        ])
        run_cli([
            "--db", str(self.db_path), "execute", "--finding", finding_id,
            "--actor", "worker-01", "--dry-run",
        ])

        with self.assertRaises(PermissionError):
            run_cli([
                "--db", str(self.db_path), "verify", "--finding", finding_id,
                "--actor", "WORKER-01",
            ])

        _, verification = run_cli([
            "--db", str(self.db_path), "verify", "--finding", finding_id,
            "--actor", "verifier-01",
        ])
        self.assertTrue(verification["passed"])
        _, closed = run_cli([
            "--db", str(self.db_path), "close", "--finding", finding_id,
            "--actor", "Verifier-01", "--reason", "All simulated checks passed",
        ])
        self.assertEqual(closed["status"], "closed")
        self.assertEqual(closed["executor_id"], "worker-01")


if __name__ == "__main__":
    unittest.main()
