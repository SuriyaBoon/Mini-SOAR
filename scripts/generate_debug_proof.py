"""Run real concept validation and render reproducible proof screenshots."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sqlite3
import subprocess
import sys
import tempfile
import textwrap
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from mini_soar.service import MiniSoarService


SAMPLES = {
    "brute_force": ROOT / "sample_data" / "brute-force-alert.json",
    "privilege_escalation": ROOT / "sample_data" / "privilege-escalation-alert.json",
    "malware": ROOT / "sample_data" / "malware-alert.json",
}
FONT_PATHS = {
    "ui": ["C:/Windows/Fonts/segoeui.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"],
    "bold": ["C:/Windows/Fonts/seguisb.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"],
    "mono": ["C:/Windows/Fonts/CascadiaMono.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"],
}


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def complete_scenario(name: str, sample: Path, work: Path) -> dict:
    service = MiniSoarService(str(work / f"{name}.db"))
    ingested = service.ingest(load_json(sample), "proof-detector")
    finding = ingested["finding"]
    finding_id = finding["finding_id"]
    service.decide(finding_id, "proof-approver", "approved", "Approved proof scenario")
    service.plan(finding_id, "proof-analyst")
    results = service.execute(finding_id, "proof-worker", dry_run=True)
    verification = service.verify(finding_id, "proof-verifier")
    closed = service.close(finding_id, "proof-verifier", "All simulated checks passed")
    audit_valid, audit_message = service.store.verify_audit()
    snapshot = service.store.snapshot(finding_id)
    return {
        "finding_id": finding_id,
        "playbook_id": finding["playbook_id"],
        "status": closed["status"],
        "simulated": all(result["simulated"] for result in results),
        "action_count": len(results),
        "verification_passed": verification["passed"],
        "audit_valid": audit_valid,
        "audit_message": audit_message,
        "audit_events": len(snapshot["audit"]),
    }


def negative_controls(work: Path) -> dict:
    checks: dict[str, dict[str, str | bool]] = {}

    service = MiniSoarService(str(work / "live-block.db"))
    payload = load_json(SAMPLES["brute_force"])
    finding_id = service.ingest(payload)["finding"]["finding_id"]
    service.decide(finding_id, "approver", "approved", "proof")
    service.plan(finding_id, "analyst")
    try:
        service.execute(finding_id, "worker", dry_run=False)
    except RuntimeError as error:
        checks["live_execution_blocked"] = {"passed": True, "evidence": str(error)}
    else:
        checks["live_execution_blocked"] = {"passed": False, "evidence": "no error raised"}

    collision = MiniSoarService(str(work / "collision.db"))
    collision.ingest(payload)
    changed = dict(payload)
    changed["severity"] = "critical"
    try:
        collision.ingest(changed)
    except ValueError as error:
        checks["identity_conflict_blocked"] = {"passed": True, "evidence": str(error)}
    else:
        checks["identity_conflict_blocked"] = {"passed": False, "evidence": "changed payload accepted"}

    closure = MiniSoarService(str(work / "closure.db"))
    closure_id = closure.ingest(payload)["finding"]["finding_id"]
    closure.decide(closure_id, "approver", "approved", "proof")
    closure.plan(closure_id, "analyst")
    closure.execute(closure_id, "worker", dry_run=True)
    closure.verify(closure_id, "verifier-01")
    try:
        closure.close(closure_id, "verifier-02", "unauthorized closure")
    except PermissionError as error:
        checks["unauthorized_closer_blocked"] = {"passed": True, "evidence": str(error)}
    else:
        checks["unauthorized_closer_blocked"] = {"passed": False, "evidence": "different actor closed finding"}

    audit = MiniSoarService(str(work / "tamper.db"))
    audit.ingest(payload)
    with closing(sqlite3.connect(work / "tamper.db")) as db:
        db.execute("UPDATE audit_events SET details_json='{}' WHERE sequence=1")
        db.commit()
    valid, message = audit.store.verify_audit()
    checks["audit_tampering_detected"] = {"passed": not valid, "evidence": message}

    return checks


def write_text_lf(path: Path, text: str) -> None:
    """Write UTF-8 text with LF endings so manifests verify on Windows and Linux."""
    path.write_bytes(text.replace("\r\n", "\n").encode("utf-8"))


def font(kind: str, size: int) -> ImageFont.FreeTypeFont:
    for candidate in FONT_PATHS[kind]:
        if Path(candidate).exists():
            return ImageFont.truetype(candidate, size)
    raise RuntimeError(f"no supported {kind} font found")


def draw_wrapped(draw: ImageDraw.ImageDraw, text: str, xy: tuple[int, int], chosen_font, fill, width: int, spacing: int = 8) -> int:
    x, y = xy
    for paragraph in text.splitlines() or [""]:
        lines = textwrap.wrap(paragraph, width=width) or [""]
        for line in lines:
            draw.text((x, y), line, font=chosen_font, fill=fill)
            y += chosen_font.size + spacing
    return y


def render_overview(report: dict, target: Path) -> None:
    tests = report["tests"]
    if tests["count"] <= 0 or not tests["passed"]:
        raise RuntimeError("refusing to render proof without a passing test suite")
    image = Image.new("RGB", (1600, 1050), "#07111f")
    draw = ImageDraw.Draw(image)
    ui = font("ui", 27)
    ui_bold = font("bold", 30)
    title = font("bold", 48)
    mono = font("mono", 24)
    green, muted, white, cyan = "#57e389", "#9fb0c7", "#f4f7fb", "#58c7f3"

    draw.text((70, 55), "Sentinel Mini-SOAR — Debug Validation", font=title, fill=white)
    draw.text((70, 120), f"Actual local execution • {report['generated_at']}", font=ui, fill=muted)
    draw.rounded_rectangle((70, 180, 1530, 315), radius=18, fill="#10243a", outline="#244967", width=2)
    draw.text((105, 210), f"{tests['count']} / {tests['count']} TESTS PASSED", font=ui_bold, fill=green)
    draw.text((105, 252), f"Base revision: {report['source_revision']}  |  worktree={report['git_worktree']}", font=mono, fill=cyan)
    draw.text((105, 282), f"Source tree: {report['source_tree_sha256'][:16]}  |  Compile: PASS  |  Audit chain: PASS", font=mono, fill=cyan)

    y = 365
    for name, result in report["scenarios"].items():
        draw.rounded_rectangle((70, y, 1530, y + 150), radius=18, fill="#0d1d2f", outline="#203d58", width=2)
        draw.text((105, y + 22), name.replace("_", " ").upper(), font=ui_bold, fill=white)
        summary = (
            f"{result['playbook_id']}  •  status={result['status']}  •  "
            f"actions={result['action_count']}  •  simulated={str(result['simulated']).lower()}"
        )
        draw.text((105, y + 70), summary, font=mono, fill=cyan)
        draw.text((105, y + 108), f"verification=passed  •  audit={result['audit_events']} events / valid", font=mono, fill=green)
        y += 175

    draw.text((70, 930), "Evidence boundary: synthetic-lab and mock stores only — this is not production response evidence.", font=ui, fill=muted)
    image.save(target)


def render_security(report: dict, target: Path) -> None:
    image = Image.new("RGB", (1600, 1050), "#07111f")
    draw = ImageDraw.Draw(image)
    title = font("bold", 48)
    heading = font("bold", 29)
    mono = font("mono", 22)
    ui = font("ui", 25)
    green, muted, white, cyan = "#57e389", "#9fb0c7", "#f4f7fb", "#58c7f3"

    draw.text((70, 55), "Negative Security Controls — Actual Results", font=title, fill=white)
    draw.text((70, 120), "Each control below was executed against a fresh local SQLite workflow.", font=ui, fill=muted)
    y = 185
    for name, result in report["negative_controls"].items():
        draw.rounded_rectangle((70, y, 1530, y + 175), radius=18, fill="#0d1d2f", outline="#203d58", width=2)
        draw.text((105, y + 20), "PASS", font=heading, fill=green)
        draw.text((235, y + 20), name.replace("_", " ").upper(), font=heading, fill=white)
        y2 = draw_wrapped(draw, str(result["evidence"]), (105, y + 75), mono, cyan, 100, 6)
        draw.text((105, min(y2 + 6, y + 138)), "Observed from real exception/integrity output", font=ui, fill=muted)
        y += 195

    draw.text((70, 980), "Proof assets include raw unit-test output, JSON results, PNG screenshots, and SHA256SUMS.txt.", font=ui, fill=muted)
    image.save(target)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", default="docs/evidence/debug-validation")
    args = parser.parse_args()
    output = ROOT / args.output
    output.mkdir(parents=True, exist_ok=True)

    compile_result = subprocess.run(
        [sys.executable, "-m", "compileall", "-q", "mini_soar", "tests", "scripts"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    tests = subprocess.run(
        [sys.executable, "-m", "unittest", "discover", "-v"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    test_text = tests.stdout + tests.stderr
    match = re.search(r"Ran (\d+) tests", test_text)
    test_count = int(match.group(1)) if match else 0
    write_text_lf(output / "unit-tests.txt", test_text)

    revision = subprocess.run(
        ["git", "-c", "safe.directory=*", "rev-parse", "--short", "HEAD"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    status = subprocess.run(
        ["git", "-c", "safe.directory=*", "status", "--porcelain"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    source_hash = hashlib.sha256()
    source_files = sorted(
        [*ROOT.joinpath("mini_soar").rglob("*.py"), *ROOT.joinpath("tests").rglob("*.py"), Path(__file__)]
    )
    for path in source_files:
        source_hash.update(path.relative_to(ROOT).as_posix().encode("utf-8"))
        source_hash.update(path.read_bytes())

    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        scenarios = {name: complete_scenario(name, path, work) for name, path in SAMPLES.items()}
        controls = negative_controls(work)

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "source_revision": revision,
        "source_tree_sha256": source_hash.hexdigest(),
        "git_worktree": "modified" if status else "clean",
        "compile_passed": compile_result.returncode == 0,
        "tests": {"passed": tests.returncode == 0, "count": test_count},
        "scenarios": scenarios,
        "negative_controls": controls,
        "product_boundary": "concept-only; synthetic-lab; mock adapters; no production control plane",
    }
    if not report["compile_passed"] or not report["tests"]["passed"] or not all(item["audit_valid"] for item in scenarios.values()) or not all(item["passed"] for item in controls.values()):
        raise RuntimeError("proof validation failed")

    report_path = output / "proof-report.json"
    write_text_lf(report_path, json.dumps(report, indent=2, sort_keys=True) + "\n")
    render_overview(report, output / "01-debug-validation-overview.png")
    render_security(report, output / "02-security-boundaries.png")

    files = [path for path in output.iterdir() if path.is_file() and path.name != "SHA256SUMS.txt"]
    manifest = []
    for path in sorted(files):
        manifest.append(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}")
    write_text_lf(output / "SHA256SUMS.txt", "\n".join(manifest) + "\n")
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
