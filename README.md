# Sentinel Mini-SOAR

Sentinel Mini-SOAR is a concept-only Python workflow that turns a synthetic security alert into an approved, simulated response and an auditable evidence package.

[![CI](https://github.com/SuriyaBoon/Mini-SOAR/actions/workflows/ci.yml/badge.svg)](https://github.com/SuriyaBoon/Mini-SOAR/actions/workflows/ci.yml)

**Stack:** Python 3.10+, SQLite, standard-library workflow core, optional Pillow proof renderer, and GitHub Actions.
**Status:** Portfolio lab / MVP. It completes one governed response workflow end-to-end against synthetic state; it is not production-ready.

## What it is

SOC teams often need to turn an alert into a controlled response: determine the target, select a playbook, obtain approval, perform containment, verify the result, and preserve evidence. Mini-SOAR models that lifecycle for three synthetic scenarios: brute force, malware-like activity, and privilege escalation.

It validates an alert, creates a stable finding, matches a versioned allowlisted playbook, requires a concept approval role, executes only dry-run mock adapters, independently verifies the resulting mock state, and exports evidence with a hash-linked audit trail.

This repository does **not** claim ISO certification, production readiness, or replacement of an organisation's SOC, ISMS, SIEM, SOAR, or ITSM platform. It cannot change real Active Directory, endpoints, firewalls, EDR, cloud accounts, SIEM systems, or ticketing systems.

## How it works

### Enterprise context

```mermaid
flowchart TB
    ANALYST["SOC Analyst"]
    APPROVER["Security Approver"]
    VERIFIER["Independent Verifier"]
    AUDITOR["Auditor / Security Manager"]

    subgraph SOURCES["Synthetic Detection Sources"]
        LW["LogWatcher"]
        SOC["SOC-Homelab"]
    end

    subgraph SOAR["Sentinel Mini-SOAR"]
        INTAKE["Alert Intake and Validation"]
        FINDING["Finding and Risk Context"]
        PLAYBOOK["Versioned Playbook"]
        POLICY["Approval Policy"]
        PLAN["Response Plan"]
        WORKER["Dry-run Response Worker"]
        ADAPTERS["Allowlisted Mock Adapters"]
        VERIFY["Post-condition Verification"]
        EVIDENCE["Evidence and Hash-linked Audit"]
    end

    subgraph TARGETS["Synthetic Target Stores"]
        IDENTITIES["Mock Identity Store"]
        ASSETS["Mock Asset Store"]
        TICKETS["Local Ticket Store"]
    end

    ANALYST --> INTAKE
    APPROVER --> POLICY
    VERIFIER --> VERIFY
    AUDITOR --> EVIDENCE
    LW --> INTAKE
    SOC --> INTAKE
    INTAKE --> FINDING --> PLAYBOOK --> POLICY --> PLAN --> WORKER --> ADAPTERS
    ADAPTERS --> IDENTITIES
    ADAPTERS --> ASSETS
    ADAPTERS --> TICKETS
    ADAPTERS --> VERIFY --> EVIDENCE

    REAL["Real Infrastructure"]
    REAL -. "not connected" .-> ADAPTERS
```

### Lifecycle sequence

```mermaid
sequenceDiagram
    participant D as Detection Source
    participant S as Mini-SOAR
    participant G as Governance Store
    actor A as Security Approver
    participant W as Response Worker
    participant M as Mock Adapter
    actor V as Independent Verifier
    participant L as Audit Log

    D->>S: Submit synthetic alert
    S->>S: Validate and derive stable identity
    S->>G: Create or return the existing finding
    S->>L: Record alert and finding events
    S->>S: Match versioned playbook
    S->>A: Request approval for exact action hash
    A->>G: Approve or reject
    G->>L: Record approval decision
    S->>W: Create approved dry-run plan
    W->>M: Execute allowlisted mock action
    M-->>W: Return simulated before and after state
    W->>L: Record response result
    W->>V: Submit post-condition evidence
    V->>G: Pass or fail verification
    G->>L: Record verification and closure
```

### Architecture and data flow

```mermaid
flowchart LR
    SOURCE["Synthetic alert JSON"] --> CLI["CLI: mini_soar.cli"]
    CLI --> VALIDATE["Normalize and validate\nmodels.normalize_alert"]
    VALIDATE --> STORE["SQLite WorkflowStore"]
    VALIDATE --> MATCH["Validated JSON playbook policy"]
    MATCH --> FINDING["Stable finding and action hash"]
    FINDING --> APPROVAL["Approval gate"]

    ACTOR["Concept actor ID"] --> ROLE["Code-owned demo role map"]
    ROLE --> APPROVAL
    APPROVAL -->|"approved and unexpired"| PLAN["Dry-run response plan"]
    APPROVAL -->|"rejected"| REJECTED["Rejected"]
    PLAN --> WORKER["Response worker"]
    WORKER --> ADAPTERS["Allowlisted mock adapters"]
    ADAPTERS --> MOCKS["SQLite mock account, asset, and ticket stores"]
    MOCKS --> VERIFY["Independent verification"]
    VERIFY -->|"pass"| CLOSE["Close finding and ticket"]
    VERIFY -->|"fail"| REVIEW["Manual review"]
    CLOSE --> EXPORT["Closed-only evidence export"]
    EXPORT --> EVIDENCE["JSON evidence + SHA256SUMS"]

    AUDIT["Hash-linked SQLite audit events"] --- STORE
    AUDIT --- APPROVAL
    AUDIT --- WORKER
    AUDIT --- VERIFY
    AUDIT --- CLOSE
```

`mini_soar/cli.py` is the entry point. `MiniSoarService` in `mini_soar/service.py` enforces the lifecycle; `WorkflowStore` in `mini_soar/store.py` persists state and audit events. Playbooks are loaded and validated from `mini_soar/data/response-playbooks.json` by `mini_soar/playbooks.py`. The policy ships as package data (`[tool.setuptools.package-data]`), so the installed `mini-soar` console script works outside a source checkout.

The actor-role map is a small code-owned **concept control** in `service.py`; it avoids caller-selected roles in the CLI. It is not authentication and must not be treated as production RBAC.

### Workflow state machine

```mermaid
stateDiagram-v2
    [*] --> PendingApproval: supported alert at required severity
    [*] --> ManualReview: unknown kind or below threshold
    PendingApproval --> Approved: allowed concept actor approves
    PendingApproval --> Rejected: allowed concept actor rejects
    Approved --> Planned: approval unexpired and action hash matches
    Planned --> PendingVerification: all dry-run mock actions succeed
    Planned --> ManualReview: adapter error
    PendingVerification --> Verified: independent checks pass
    PendingVerification --> ManualReview: checks fail
    Verified --> Closed: successful verifier closes and audit is valid
    Rejected --> [*]
    ManualReview --> [*]
    Closed --> [*]
```

Core controls:

```text
Risk owner != Approver
Response worker != Verifier
No plan before approval
No execution after approval expiry
Approval is bound to playbook version, target context, and action hash
No closure before verification and audit validation
Replay does not create a second finding or action
Live execution is blocked in code
```

### Evidence flow

```mermaid
flowchart TB
    CLOSED["Closed finding"] --> SNAPSHOT["WorkflowStore.snapshot"]
    SNAPSHOT --> ALERT["alert.json"]
    SNAPSHOT --> FINDING["finding.json"]
    SNAPSHOT --> APPROVAL["approval.json"]
    SNAPSHOT --> PLAN["response-plan.json"]
    SNAPSHOT --> RESULTS["action-results.json"]
    SNAPSHOT --> VERIFY["verification.json"]
    SNAPSHOT --> TICKET["ticket.json"]
    SNAPSHOT --> AUDIT["audit-events.json"]
    ALERT --> MANIFEST["SHA256SUMS.txt"]
    FINDING --> MANIFEST
    APPROVAL --> MANIFEST
    PLAN --> MANIFEST
    RESULTS --> MANIFEST
    VERIFY --> MANIFEST
    TICKET --> MANIFEST
    AUDIT --> MANIFEST
```

## Commands used

Python 3.10 or later is required. The workflow core uses the standard library; the optional proof renderer needs Pillow.

```powershell
pip install -e ".[proof]"
python -m mini_soar.cli --db runtime/manual.db init
```

### Run the complete synthetic demo

```powershell
python -m mini_soar.cli --db runtime/demo.db demo `
  --alert sample_data/brute-force-alert.json `
  --output runtime/evidence/brute-force-demo
```

The command runs ingest, approval, planning, dry-run execution, verification, closure, evidence export, and audit verification. It requires a fresh database for that alert.

### Run each workflow step

```powershell
python -m mini_soar.cli --db runtime/manual.db ingest `
  --alert sample_data/brute-force-alert.json

python -m mini_soar.cli --db runtime/manual.db approve `
  --finding <finding-id> `
  --actor approver-01 `
  --reason "Approved synthetic containment demo"

python -m mini_soar.cli --db runtime/manual.db plan `
  --finding <finding-id> `
  --actor analyst-01

python -m mini_soar.cli --db runtime/manual.db execute `
  --finding <finding-id> `
  --actor worker-01 `
  --dry-run

python -m mini_soar.cli --db runtime/manual.db verify `
  --finding <finding-id> `
  --actor verifier-01

python -m mini_soar.cli --db runtime/manual.db close `
  --finding <finding-id> `
  --actor verifier-01 `
  --reason "All simulated post-conditions passed"
```

### Inspect and export evidence

```powershell
python -m mini_soar.cli --db runtime/manual.db show --finding <finding-id>

python -m mini_soar.cli --db runtime/manual.db export-evidence `
  --finding <finding-id> `
  --output runtime/evidence/manual

python -m mini_soar.cli --db runtime/manual.db audit-verify
```

`export-evidence` accepts only a closed finding whose audit chain is valid. Its JSON result returns `finding_id` and `manifest_sha256` — the lowercase SHA-256 digest of the exact `SHA256SUMS.txt` bytes written to disk — for downstream `SentinelGRC` `--expected-manifest-sha256` pinning.

### Run tests and regenerate proof

```powershell
python -m compileall -q mini_soar tests scripts
python -m unittest discover -v
python scripts/generate_debug_proof.py --output docs/evidence/debug-validation
```

## Evidence that it works

The current local validation recorded in this repository ran:

```text
Ran 37 tests ... OK
```

using:

```powershell
python -m unittest discover -v
```

The proof runner also compiled the project, completed all three synthetic playbooks, and checked four negative controls. Its machine-readable output is [`proof-report.json`](docs/evidence/debug-validation/proof-report.json):

- `brute_force`: closed, 2 simulated actions, valid 10-event audit chain.
- `malware`: closed, 2 simulated actions, valid 10-event audit chain.
- `privilege_escalation`: closed, 1 simulated action, valid 9-event audit chain.
- Negative controls: live execution blocked, alert identity conflict blocked, unauthorised closure blocked, and audit tampering detected.

![Synthetic workflow validation overview](docs/evidence/debug-validation/01-debug-validation-overview.png)

![Synthetic security-boundary validation](docs/evidence/debug-validation/02-security-boundaries.png)

Two evidence sets are tracked:

- [`docs/evidence/concept-validation/`](docs/evidence/concept-validation/) contains a sanitized single-scenario evidence package: alert, finding, approval, plan, action results, verification, ticket, audit events, and their SHA-256 manifest.
- [`docs/evidence/debug-validation/`](docs/evidence/debug-validation/) contains reproducible proof output: the test transcript, screenshots rendered from that output, `proof-report.json`, and `SHA256SUMS.txt`.

This is validation against synthetic-lab state. It is not testing against production infrastructure.

## What problem it solves

An analyst response can become inconsistent when each alert requires manual containment steps, approval chasing, ticket creation, verification, and evidence collection. Mini-SOAR demonstrates a repeatable control flow: duplicate alerts resolve to the same stable finding, only reviewed playbooks can be planned, the worker cannot verify its own result, and closure requires successful verification.

The practical portfolio question it answers is: **how can a detection be converted into a controlled, reviewable simulated response without hiding decisions or evidence?**

## Safety model

The following guardrails exist in the code and tests:

- `models.normalize_alert()` accepts only `environment="synthetic-lab"` and requires a timezone-bearing ISO-8601 detection timestamp.
- `MiniSoarService.execute(..., dry_run=False)` always raises; every adapter in `mini_soar/adapters.py` changes only SQLite mock state.
- `mini_soar/playbooks.py` loads a validated, dry-run-only policy file; adapters are resolved through an allowlist.
- Approval is bound to playbook version, action list, finding ID, alert ID, account, asset, dry-run mode, and synthetic environment through `action_hash()`.
- The risk owner cannot approve their own finding; the response worker cannot verify their own action; only the successful verifier can close.
- Approval expires after the playbook TTL. The finding must be planned before execution, and it cannot be executed again after entering verification.
- A replay with the same stable identity returns the existing finding. A changed payload under that identity is rejected and audited.
- Adapter errors move the finding to `manual_review`; closure and evidence export require a valid audit chain.

These controls are designed for the simulated workflow. The local actor map and local hash chain are not substitutes for central authentication or immutable production audit storage.

## Repository structure

```text
Mini-SOAR/
├── mini_soar/
│   ├── cli.py          # Command-line entry point
│   ├── models.py       # Alert validation, stable IDs, and action hashes
│   ├── playbooks.py    # Validated loading of response-playbooks.json
│   ├── service.py      # Workflow state transitions and control checks
│   ├── adapters.py     # Allowlisted simulation-only response actions
│   ├── store.py        # SQLite schema, workflow records, and audit chain
│   └── data/
│       └── response-playbooks.json  # Versioned synthetic/dry-run playbook policy
├── sample_data/        # Brute-force, malware, and privilege-escalation alerts
├── tests/
│   ├── test_workflow.py          # Workflow and negative-control tests
│   ├── test_cli.py               # CLI command and scenario coverage
│   ├── test_packaging.py         # Packaged playbook policy checks
│   └── test_store_concurrency.py # Concurrent audit-chain append test
├── scripts/
│   └── generate_debug_proof.py  # Re-runs validation and renders proof images
├── docs/
│   ├── blueprint.md
│   ├── runbook.md
│   ├── security-model.md
│   └── evidence/
│       ├── concept-validation/
│       └── debug-validation/
└── .github/workflows/ci.yml  # Compile, unit-test, evidence-checksum, and 3-scenario demo CI
```

## Production boundary

This repository must not be used to trigger real incident response. Before any production go-live decision, it would need at least:

- authenticated SSO/OIDC identities, MFA, and server-side RBAC;
- a managed transactional database, migrations, backups, restore tests, and concurrency controls;
- a durable queue/worker model with timeouts, retries, idempotency leases, and partial-failure recovery;
- real integrations with scoped service identities, target allowlists, secrets management, TLS, and rollback/compensation design;
- central structured logging, metrics, tracing, health checks, alerting, and operational runbooks;
- signed and externally immutable audit/evidence storage, retention controls, and access review;
- threat modelling, security testing, dependency scanning, deployment automation, and independent assessment.

Those capabilities are intentionally absent. SQLite, the concept actor map, mock adapters, and local evidence files exist only to demonstrate the workflow safely.

## Planned integration

Mini-SOAR exports a closed evidence package that is suitable for a governance/evidence sink. This repository itself contains no SentinelGRC connector or network integration; within this repository, that connection is **designed as an artifact boundary, not built as a runtime dependency**.

The current repository boundary is therefore explicit: Mini-SOAR produces synthetic, closed, verified evidence; any external system must consume that evidence through separately reviewed integration code.
