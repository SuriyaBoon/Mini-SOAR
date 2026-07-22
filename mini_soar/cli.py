"""Command-line interface for the concept workflow."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from .service import MiniSoarService


def load_json(path: str) -> dict[str, Any]:
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("input file must contain a JSON object")
    return payload


def emit(value: Any) -> None:
    print(json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Sentinel Mini-SOAR concept-only orchestrator")
    parser.add_argument("--db", default="runtime/mini-soar.db", help="SQLite workflow database")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("init", help="Initialize the SQLite workflow store")

    ingest = sub.add_parser("ingest", help="Ingest a synthetic security alert")
    ingest.add_argument("--alert", required=True)
    ingest.add_argument("--actor", default="detector-connector")

    for name, decision in (("approve", "approved"), ("reject", "rejected")):
        command = sub.add_parser(name, help=f"Record an {decision} decision")
        command.add_argument("--finding", required=True)
        command.add_argument("--actor", required=True)
        command.add_argument("--role", required=True)
        command.add_argument("--reason", required=True)
        command.set_defaults(decision=decision)

    plan = sub.add_parser("plan", help="Create an approved dry-run response plan")
    plan.add_argument("--finding", required=True)
    plan.add_argument("--actor", required=True)

    execute = sub.add_parser("execute", help="Execute allowlisted mock adapters")
    execute.add_argument("--finding", required=True)
    execute.add_argument("--actor", required=True)
    execute.add_argument("--dry-run", action="store_true", required=True)

    verify = sub.add_parser("verify", help="Verify simulated post-conditions")
    verify.add_argument("--finding", required=True)
    verify.add_argument("--actor", required=True)
    verify.add_argument("--notes", default="")
    verify.add_argument("--force-fail", action="store_true")

    close = sub.add_parser("close", help="Close a verified finding")
    close.add_argument("--finding", required=True)
    close.add_argument("--actor", required=True)
    close.add_argument("--reason", required=True)

    show = sub.add_parser("show", help="Show the complete finding timeline")
    show.add_argument("--finding", required=True)

    export = sub.add_parser("export-evidence", help="Export a sanitized evidence package")
    export.add_argument("--finding", required=True)
    export.add_argument("--output", required=True)

    sub.add_parser("audit-verify", help="Verify the hash-linked audit chain")

    demo = sub.add_parser("demo", help="Run an end-to-end portfolio scenario")
    demo.add_argument("--alert", required=True)
    demo.add_argument("--output", default="runtime/evidence/demo")

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    service = MiniSoarService(args.db)

    if args.command == "init":
        emit({"database": args.db, "status": "initialized", "mode": "concept-only"})
    elif args.command == "ingest":
        emit(service.ingest(load_json(args.alert), args.actor))
    elif args.command in {"approve", "reject"}:
        emit(service.decide(args.finding, args.actor, args.role, args.decision, args.reason))
    elif args.command == "plan":
        emit(service.plan(args.finding, args.actor))
    elif args.command == "execute":
        emit(service.execute(args.finding, args.actor, dry_run=args.dry_run))
    elif args.command == "verify":
        passed = False if args.force_fail else None
        emit(service.verify(args.finding, args.actor, passed=passed, notes=args.notes))
    elif args.command == "close":
        emit(service.close(args.finding, args.actor, args.reason))
    elif args.command == "show":
        emit(service.store.snapshot(args.finding))
    elif args.command == "export-evidence":
        emit(service.export_evidence(args.finding, args.output))
    elif args.command == "audit-verify":
        valid, message = service.store.verify_audit()
        emit({"valid": valid, "message": message})
        return 0 if valid else 1
    elif args.command == "demo":
        ingested = service.ingest(load_json(args.alert), "demo-detector")
        finding_id = ingested["finding"]["finding_id"]
        if not ingested["created"]:
            raise RuntimeError("demo database already contains this alert; use a fresh database")
        finding = ingested["finding"]
        if finding["status"] == "manual_review":
            emit(service.store.snapshot(finding_id))
            return 0
        role = "security_manager" if finding["playbook_id"] in {"PB-PE-001", "PB-ML-001"} else "security_responder"
        service.decide(finding_id, "approver-01", role, "approved", "Approved synthetic portfolio response")
        service.plan(finding_id, "analyst-01")
        service.execute(finding_id, "worker-01", dry_run=True)
        service.verify(finding_id, "verifier-01")
        service.close(finding_id, "verifier-01", "All simulated post-conditions passed")
        evidence = service.export_evidence(finding_id, args.output)
        valid, message = service.store.verify_audit()
        emit({
            "finding_id": finding_id,
            "status": service.store.get_finding(finding_id)["status"],
            "evidence": evidence,
            "audit": {"valid": valid, "message": message},
            "simulated": True,
        })
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
