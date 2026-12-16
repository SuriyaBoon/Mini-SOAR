"""SQLite workflow store and tamper-evident audit chain."""

from __future__ import annotations

import json
import sqlite3
import time
from contextlib import closing, contextmanager
from pathlib import Path
from typing import Any, Iterator

from .models import SUPPORTED_KINDS, canonical_json, sha256_text, utc_now


GENESIS_HASH = "0" * 64

# Mandatory lifecycle evidence per terminal/intermediate finding status. A status may also
# require one event out of an alternative set (for example a finding can land in
# manual_review because of a missing playbook, a failed mock action or a failed verification).
LIFECYCLE_REQUIRED_EVENTS: dict[str, tuple[set[str], set[str] | None]] = {
    "pending_approval": ({"alert_received", "finding_created"}, None),
    "manual_review": (
        {"alert_received", "finding_created"},
        {"manual_review_required", "mock_action_failed", "verification_failed"},
    ),
    "approved": ({"alert_received", "finding_created", "approval_approved"}, None),
    "rejected": ({"alert_received", "finding_created", "approval_rejected"}, None),
    "planned": (
        {"alert_received", "finding_created", "approval_approved", "plan_created"},
        None,
    ),
    "pending_verification": (
        {"alert_received", "finding_created", "approval_approved", "plan_created",
         "response_started", "response_completed"},
        None,
    ),
    "verified": (
        {"alert_received", "finding_created", "approval_approved", "plan_created",
         "response_started", "response_completed", "verification_passed"},
        None,
    ),
    "closed": (
        {"alert_received", "finding_created", "approval_approved", "plan_created",
         "response_started", "response_completed", "verification_passed", "finding_closed"},
        None,
    ),
}


class WorkflowStore:
    def __init__(self, path: str) -> None:
        self.path = str(Path(path))
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self.initialize()

    def connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
        return db

    @contextmanager
    def _connection(self, db: sqlite3.Connection | None = None) -> Iterator[sqlite3.Connection]:
        """Yield a caller-owned connection or a short-lived standalone one."""
        if db is not None:
            yield db
            return
        with closing(self.connect()) as owned:
            yield owned

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """Open one ``BEGIN IMMEDIATE`` transaction with bounded exponential backoff."""
        deadline = time.monotonic() + 10.0
        delay = 0.01
        db: sqlite3.Connection | None = None
        while db is None:
            candidate = self.connect()
            candidate.isolation_level = None
            try:
                candidate.execute("BEGIN IMMEDIATE")
            except sqlite3.OperationalError:
                candidate.close()
                if time.monotonic() >= deadline:
                    raise
                time.sleep(delay)
                delay = min(delay * 2, 0.5)
                continue
            db = candidate
        try:
            yield db
        except BaseException:
            try:
                db.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        else:
            db.execute("COMMIT")
        finally:
            db.close()

    def initialize(self) -> None:
        schema = """
        CREATE TABLE IF NOT EXISTS alerts (
            alert_id TEXT PRIMARY KEY,
            identity_hash TEXT UNIQUE NOT NULL,
            source TEXT NOT NULL,
            source_event_id TEXT NOT NULL,
            kind TEXT NOT NULL,
            severity TEXT NOT NULL,
            detected_at TEXT NOT NULL,
            asset_id TEXT NOT NULL,
            account TEXT,
            source_ip TEXT,
            message TEXT NOT NULL,
            evidence_ref TEXT,
            environment TEXT NOT NULL CHECK(environment = 'synthetic-lab'),
            risk_owner TEXT NOT NULL,
            payload_hash TEXT NOT NULL,
            received_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS findings (
            finding_id TEXT PRIMARY KEY,
            alert_id TEXT UNIQUE NOT NULL REFERENCES alerts(alert_id),
            title TEXT NOT NULL,
            risk_owner TEXT NOT NULL,
            severity TEXT NOT NULL,
            status TEXT NOT NULL,
            playbook_id TEXT,
            playbook_version INTEGER,
            action_hash TEXT,
            executor_id TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS approvals (
            approval_id TEXT PRIMARY KEY,
            finding_id TEXT NOT NULL REFERENCES findings(finding_id),
            playbook_id TEXT NOT NULL,
            playbook_version INTEGER NOT NULL,
            action_hash TEXT NOT NULL,
            actor_id TEXT NOT NULL,
            actor_role TEXT NOT NULL,
            decision TEXT NOT NULL,
            reason TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            decided_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS plans (
            plan_id TEXT PRIMARY KEY,
            finding_id TEXT UNIQUE NOT NULL REFERENCES findings(finding_id),
            playbook_id TEXT NOT NULL,
            playbook_version INTEGER NOT NULL,
            action_hash TEXT NOT NULL,
            actions_json TEXT NOT NULL,
            mode TEXT NOT NULL CHECK(mode = 'dry-run'),
            environment TEXT NOT NULL CHECK(environment = 'synthetic-lab'),
            created_by TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS action_results (
            result_id TEXT PRIMARY KEY,
            plan_id TEXT NOT NULL REFERENCES plans(plan_id),
            finding_id TEXT NOT NULL REFERENCES findings(finding_id),
            adapter TEXT NOT NULL,
            action_type TEXT NOT NULL,
            simulated INTEGER NOT NULL CHECK(simulated = 1),
            before_json TEXT NOT NULL,
            after_json TEXT NOT NULL,
            status TEXT NOT NULL,
            actor_id TEXT NOT NULL,
            created_at TEXT NOT NULL,
            UNIQUE(plan_id, adapter, action_type)
        );
        CREATE TABLE IF NOT EXISTS verifications (
            verification_id TEXT PRIMARY KEY,
            finding_id TEXT NOT NULL REFERENCES findings(finding_id),
            verifier_id TEXT NOT NULL,
            passed INTEGER NOT NULL,
            checks_json TEXT NOT NULL,
            notes TEXT NOT NULL,
            verified_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS tickets (
            ticket_id TEXT PRIMARY KEY,
            finding_id TEXT UNIQUE NOT NULL REFERENCES findings(finding_id),
            title TEXT NOT NULL,
            status TEXT NOT NULL,
            created_at TEXT NOT NULL,
            closed_at TEXT
        );
        CREATE TABLE IF NOT EXISTS mock_accounts (
            account TEXT PRIMARY KEY,
            enabled INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS mock_assets (
            asset_id TEXT PRIMARY KEY,
            network_state TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS audit_events (
            sequence INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id TEXT UNIQUE NOT NULL,
            finding_id TEXT,
            actor_id TEXT NOT NULL,
            actor_type TEXT NOT NULL,
            event_type TEXT NOT NULL,
            details_json TEXT NOT NULL,
            previous_hash TEXT NOT NULL,
            event_hash TEXT NOT NULL,
            occurred_at TEXT NOT NULL
        );
        """
        with closing(self.connect()) as db:
            db.executescript(schema)
            db.commit()

    @staticmethod
    def _dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
        return dict(row) if row is not None else None

    @staticmethod
    def _decode_verification(row: sqlite3.Row | None) -> dict[str, Any] | None:
        result = WorkflowStore._dict(row)
        if result is None:
            return None
        result["passed"] = bool(result["passed"])
        result["checks"] = json.loads(result.pop("checks_json"))
        return result

    @staticmethod
    def _decode_alert(row: sqlite3.Row | None) -> dict[str, Any] | None:
        result = WorkflowStore._dict(row)
        if result is None:
            return None
        result["supported"] = result["kind"] in SUPPORTED_KINDS
        return result

    def _append_audit_on(
        self,
        db: sqlite3.Connection,
        event_type: str,
        actor_id: str,
        actor_type: str,
        finding_id: str | None,
        details: dict[str, Any],
    ) -> dict[str, Any]:
        last = db.execute(
            "SELECT event_hash FROM audit_events ORDER BY sequence DESC LIMIT 1"
        ).fetchone()
        previous_hash = last["event_hash"] if last else GENESIS_HASH
        occurred_at = utc_now()
        seed = canonical_json({
            "event_type": event_type,
            "actor_id": actor_id,
            "finding_id": finding_id,
            "occurred_at": occurred_at,
            "details": details,
            "previous_hash": previous_hash,
        })
        event_id = "AUD-" + sha256_text(seed)[:16].upper()
        material = {
            "event_id": event_id,
            "finding_id": finding_id,
            "actor_id": actor_id,
            "actor_type": actor_type,
            "event_type": event_type,
            "details": details,
            "previous_hash": previous_hash,
            "occurred_at": occurred_at,
        }
        event_hash = sha256_text(canonical_json(material))
        db.execute(
            """INSERT INTO audit_events
            (event_id, finding_id, actor_id, actor_type, event_type,
             details_json, previous_hash, event_hash, occurred_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (event_id, finding_id, actor_id, actor_type, event_type,
             canonical_json(details), previous_hash, event_hash, occurred_at),
        )
        return {**material, "event_hash": event_hash}

    def append_audit(
        self,
        event_type: str,
        actor_id: str,
        actor_type: str,
        finding_id: str | None,
        details: dict[str, Any],
        db: sqlite3.Connection | None = None,
    ) -> dict[str, Any]:
        # The tail read and the insert must be one transaction: two writers that read the
        # same previous_hash would fork the chain and permanently fail verify_audit().
        if db is not None:
            return self._append_audit_on(db, event_type, actor_id, actor_type, finding_id, details)
        deadline = time.monotonic() + 10.0
        delay = 0.01
        while True:
            try:
                with closing(self.connect()) as owned:
                    owned.isolation_level = None
                    owned.execute("BEGIN IMMEDIATE")
                    try:
                        record = self._append_audit_on(
                            owned, event_type, actor_id, actor_type, finding_id, details
                        )
                        owned.execute("COMMIT")
                    except BaseException:
                        try:
                            owned.execute("ROLLBACK")
                        except sqlite3.Error:
                            pass
                        raise
                return record
            except sqlite3.OperationalError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(delay)
                delay = min(delay * 2, 0.5)

    def verify_audit(self) -> tuple[bool, str]:
        previous = GENESIS_HASH
        with closing(self.connect()) as db:
            rows = db.execute("SELECT * FROM audit_events ORDER BY sequence").fetchall()
            findings = db.execute(
                "SELECT finding_id, status FROM findings ORDER BY created_at, finding_id"
            ).fetchall()
        for row in rows:
            details = json.loads(row["details_json"])
            material = {
                "event_id": row["event_id"],
                "finding_id": row["finding_id"],
                "actor_id": row["actor_id"],
                "actor_type": row["actor_type"],
                "event_type": row["event_type"],
                "details": details,
                "previous_hash": row["previous_hash"],
                "occurred_at": row["occurred_at"],
            }
            calculated = sha256_text(canonical_json(material))
            if row["previous_hash"] != previous or row["event_hash"] != calculated:
                return False, f"audit chain invalid at {row['event_id']}"
            previous = row["event_hash"]

        # A valid hash chain over a truncated table is still a truncated history: every
        # finding must still carry the lifecycle evidence implied by its current status.
        events_by_finding: dict[str, set[str]] = {}
        for row in rows:
            finding_ref = row["finding_id"]
            if finding_ref is None:
                continue
            events_by_finding.setdefault(finding_ref, set()).add(row["event_type"])
        for finding in findings:
            fid = finding["finding_id"]
            observed = events_by_finding.get(fid, set())
            required, alternatives = LIFECYCLE_REQUIRED_EVENTS.get(finding["status"], (set(), None))
            if not required.issubset(observed):
                return False, f"audit chain invalid: missing lifecycle events for {fid}"
            if alternatives is not None and not alternatives & observed:
                return False, f"audit chain invalid: missing lifecycle events for {fid}"
        return True, f"audit chain valid ({len(rows)} events)"

    def insert_alert(self, alert: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        with closing(self.connect()) as db:
            existing = db.execute(
                "SELECT * FROM alerts WHERE identity_hash = ?", (alert["identity_hash"],)
            ).fetchone()
            if existing:
                decoded = self._decode_alert(existing)
                assert decoded is not None
                return decoded, False
            db.execute(
                """INSERT INTO alerts
                (alert_id, identity_hash, source, source_event_id, kind, severity,
                 detected_at, asset_id, account, source_ip, message, evidence_ref,
                 environment, risk_owner, payload_hash, received_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (alert["alert_id"], alert["identity_hash"], alert["source"],
                 alert["source_event_id"], alert["kind"], alert["severity"],
                 alert["detected_at"], alert["asset_id"], alert["account"],
                 alert["source_ip"], alert["message"], alert["evidence_ref"],
                 alert["environment"], alert["risk_owner"], alert["payload_hash"], utc_now()),
            )
            db.commit()
            return alert, True

    def insert_finding(self, finding: dict[str, Any]) -> None:
        now = utc_now()
        with closing(self.connect()) as db:
            db.execute(
                """INSERT INTO findings
                (finding_id, alert_id, title, risk_owner, severity, status,
                 playbook_id, playbook_version, action_hash, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (finding["finding_id"], finding["alert_id"], finding["title"],
                 finding["risk_owner"], finding["severity"], finding["status"],
                 finding.get("playbook_id"), finding.get("playbook_version"),
                 finding.get("action_hash"), now, now),
            )
            db.commit()

    def get_finding(self, finding_id: str, db: sqlite3.Connection | None = None) -> dict[str, Any]:
        with self._connection(db) as conn:
            row = conn.execute(
                "SELECT * FROM findings WHERE finding_id = ?", (finding_id,)
            ).fetchone()
        if not row:
            raise KeyError(f"finding not found: {finding_id}")
        return dict(row)

    def get_finding_by_alert(self, alert_id: str) -> dict[str, Any]:
        with closing(self.connect()) as db:
            row = db.execute("SELECT * FROM findings WHERE alert_id = ?", (alert_id,)).fetchone()
        if not row:
            raise KeyError(f"finding not found for alert: {alert_id}")
        return dict(row)

    def get_alert_for_finding(
        self, finding_id: str, db: sqlite3.Connection | None = None
    ) -> dict[str, Any]:
        with self._connection(db) as conn:
            row = conn.execute(
                "SELECT a.* FROM alerts a JOIN findings f ON f.alert_id=a.alert_id WHERE f.finding_id=?",
                (finding_id,),
            ).fetchone()
        decoded = self._decode_alert(row)
        if decoded is None:
            raise KeyError(f"alert not found for finding: {finding_id}")
        return decoded

    def update_finding(
        self,
        finding_id: str,
        status: str,
        expected_status: str | None = None,
        db: sqlite3.Connection | None = None,
        **fields: Any,
    ) -> None:
        allowed = {"playbook_id", "playbook_version", "action_hash", "executor_id"}
        invalid = set(fields) - allowed
        if invalid:
            raise ValueError(f"invalid finding update fields: {sorted(invalid)}")
        assignments = ["status = ?", "updated_at = ?"]
        values: list[Any] = [status, utc_now()]
        for key, value in fields.items():
            assignments.append(f"{key} = ?")
            values.append(value)
        where = "finding_id = ?"
        values.append(finding_id)
        if expected_status is not None:
            where += " AND status = ?"
            values.append(expected_status)
        with self._connection(db) as conn:
            cursor = conn.execute(
                f"UPDATE findings SET {', '.join(assignments)} WHERE {where}", values
            )
            if expected_status is not None and cursor.rowcount != 1:
                current = conn.execute(
                    "SELECT status FROM findings WHERE finding_id = ?", (finding_id,)
                ).fetchone()
                if current is None:
                    raise KeyError(f"finding not found: {finding_id}")
                raise RuntimeError(
                    f"finding {finding_id} is {current['status']}; expected {expected_status}"
                )
            if db is None:
                conn.commit()

    def insert_approval(
        self, record: dict[str, Any], db: sqlite3.Connection | None = None
    ) -> None:
        with self._connection(db) as conn:
            conn.execute(
                """INSERT INTO approvals VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                tuple(record[key] for key in (
                    "approval_id", "finding_id", "playbook_id", "playbook_version",
                    "action_hash", "actor_id", "actor_role", "decision", "reason",
                    "expires_at", "decided_at",
                )),
            )
            if db is None:
                conn.commit()

    def latest_approval(
        self, finding_id: str, db: sqlite3.Connection | None = None
    ) -> dict[str, Any] | None:
        with self._connection(db) as conn:
            row = conn.execute(
                "SELECT * FROM approvals WHERE finding_id=? ORDER BY decided_at DESC LIMIT 1",
                (finding_id,),
            ).fetchone()
        return self._dict(row)

    def insert_plan(self, plan: dict[str, Any], db: sqlite3.Connection | None = None) -> None:
        with self._connection(db) as conn:
            conn.execute(
                """INSERT INTO plans VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (plan["plan_id"], plan["finding_id"], plan["playbook_id"],
                 plan["playbook_version"], plan["action_hash"],
                 canonical_json(plan["actions"]), "dry-run", "synthetic-lab",
                 plan["created_by"], plan["created_at"]),
            )
            if db is None:
                conn.commit()

    def get_plan(self, finding_id: str, db: sqlite3.Connection | None = None) -> dict[str, Any]:
        with self._connection(db) as conn:
            row = conn.execute(
                "SELECT * FROM plans WHERE finding_id=?", (finding_id,)
            ).fetchone()
        if not row:
            raise KeyError(f"plan not found for finding: {finding_id}")
        result = dict(row)
        result["actions"] = json.loads(result.pop("actions_json"))
        return result

    def insert_action_result(self, result: dict[str, Any]) -> None:
        with closing(self.connect()) as db:
            db.execute(
                """INSERT OR IGNORE INTO action_results
                (result_id, plan_id, finding_id, adapter, action_type, simulated,
                 before_json, after_json, status, actor_id, created_at)
                VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?)""",
                (result["result_id"], result["plan_id"], result["finding_id"],
                 result["adapter"], result["action_type"],
                 canonical_json(result["before_state"]), canonical_json(result["after_state"]),
                 result["status"], result["actor_id"], result["created_at"]),
            )
            db.commit()

    def action_results(
        self, finding_id: str, db: sqlite3.Connection | None = None
    ) -> list[dict[str, Any]]:
        with self._connection(db) as conn:
            rows = conn.execute(
                "SELECT * FROM action_results WHERE finding_id=? ORDER BY created_at", (finding_id,)
            ).fetchall()
        results = []
        for row in rows:
            item = dict(row)
            item["simulated"] = bool(item["simulated"])
            item["before_state"] = json.loads(item.pop("before_json"))
            item["after_state"] = json.loads(item.pop("after_json"))
            results.append(item)
        return results

    def insert_verification(
        self, record: dict[str, Any], db: sqlite3.Connection | None = None
    ) -> None:
        with self._connection(db) as conn:
            conn.execute(
                "INSERT INTO verifications VALUES (?, ?, ?, ?, ?, ?, ?)",
                (record["verification_id"], record["finding_id"], record["verifier_id"],
                 int(record["passed"]), canonical_json(record["checks"]), record["notes"],
                 record["verified_at"]),
            )
            if db is None:
                conn.commit()

    def latest_verification(
        self, finding_id: str, db: sqlite3.Connection | None = None
    ) -> dict[str, Any] | None:
        with self._connection(db) as conn:
            row = conn.execute(
                "SELECT * FROM verifications WHERE finding_id=? ORDER BY verified_at DESC LIMIT 1",
                (finding_id,),
            ).fetchone()
        return self._decode_verification(row)

    def upsert_ticket(self, finding_id: str, title: str, status: str) -> dict[str, Any]:
        ticket_id = "TKT-" + sha256_text(finding_id)[:12].upper()
        now = utc_now()
        with closing(self.connect()) as db:
            db.execute(
                """INSERT INTO tickets(ticket_id,finding_id,title,status,created_at,closed_at)
                VALUES(?,?,?,?,?,NULL)
                ON CONFLICT(finding_id) DO UPDATE SET status=excluded.status""",
                (ticket_id, finding_id, title, status, now),
            )
            row = db.execute("SELECT * FROM tickets WHERE finding_id=?", (finding_id,)).fetchone()
            db.commit()
        return dict(row)

    def close_ticket(self, finding_id: str, db: sqlite3.Connection | None = None) -> None:
        with self._connection(db) as conn:
            conn.execute(
                "UPDATE tickets SET status='closed', closed_at=? WHERE finding_id=?",
                (utc_now(), finding_id),
            )
            if db is None:
                conn.commit()

    def ensure_mock_account(self, account: str, db: sqlite3.Connection | None = None) -> None:
        with self._connection(db) as conn:
            conn.execute("INSERT OR IGNORE INTO mock_accounts VALUES (?, 1)", (account,))
            if db is None:
                conn.commit()

    def mock_account(
        self, account: str, db: sqlite3.Connection | None = None
    ) -> dict[str, Any]:
        self.ensure_mock_account(account, db=db)
        with self._connection(db) as conn:
            row = conn.execute("SELECT * FROM mock_accounts WHERE account=?", (account,)).fetchone()
        return {"account": row["account"], "enabled": bool(row["enabled"])}

    def disable_mock_account(self, account: str) -> dict[str, Any]:
        self.ensure_mock_account(account)
        with closing(self.connect()) as db:
            db.execute("UPDATE mock_accounts SET enabled=0 WHERE account=?", (account,))
            db.commit()
        return self.mock_account(account)

    def ensure_mock_asset(self, asset_id: str, db: sqlite3.Connection | None = None) -> None:
        with self._connection(db) as conn:
            conn.execute("INSERT OR IGNORE INTO mock_assets VALUES (?, 'connected')", (asset_id,))
            if db is None:
                conn.commit()

    def mock_asset(
        self, asset_id: str, db: sqlite3.Connection | None = None
    ) -> dict[str, Any]:
        self.ensure_mock_asset(asset_id, db=db)
        with self._connection(db) as conn:
            row = conn.execute("SELECT * FROM mock_assets WHERE asset_id=?", (asset_id,)).fetchone()
        return {"asset_id": row["asset_id"], "network_state": row["network_state"]}

    def isolate_mock_asset(self, asset_id: str) -> dict[str, Any]:
        self.ensure_mock_asset(asset_id)
        with closing(self.connect()) as db:
            db.execute("UPDATE mock_assets SET network_state='isolated' WHERE asset_id=?", (asset_id,))
            db.commit()
        return self.mock_asset(asset_id)

    def snapshot(self, finding_id: str) -> dict[str, Any]:
        with closing(self.connect()) as db:
            audit = []
            for row in db.execute(
                """SELECT event_id,finding_id,actor_id,actor_type,event_type,
                details_json,previous_hash,event_hash,occurred_at
                FROM audit_events WHERE finding_id=? ORDER BY sequence""",
                (finding_id,),
            ).fetchall():
                item = dict(row)
                item["details"] = json.loads(item.pop("details_json"))
                audit.append(item)
            ticket = self._dict(db.execute("SELECT * FROM tickets WHERE finding_id=?", (finding_id,)).fetchone())
            verification = self._decode_verification(db.execute(
                "SELECT * FROM verifications WHERE finding_id=? ORDER BY verified_at DESC LIMIT 1",
                (finding_id,),
            ).fetchone())
        return {
            "finding": self.get_finding(finding_id),
            "alert": self.get_alert_for_finding(finding_id),
            "approval": self.latest_approval(finding_id),
            "plan": self.get_plan(finding_id) if self._plan_exists(finding_id) else None,
            "action_results": self.action_results(finding_id),
            "verification": verification,
            "ticket": ticket,
            "audit": audit,
        }

    def _plan_exists(self, finding_id: str) -> bool:
        with closing(self.connect()) as db:
            return db.execute("SELECT 1 FROM plans WHERE finding_id=?", (finding_id,)).fetchone() is not None
