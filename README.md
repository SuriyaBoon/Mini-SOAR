# Sentinel Mini-SOAR

[![CI](https://github.com/SuriyaBoon/Mini-SOAR/actions/workflows/ci.yml/badge.svg)](https://github.com/SuriyaBoon/Mini-SOAR/actions/workflows/ci.yml)

Sentinel Mini-SOAR is a concept-only, approval-driven security response
orchestrator. It connects alerts from projects such as LogWatcher and
SOC-Homelab to a governed response lifecycle with playbooks, human approval,
dry-run mock actions, independent verification, tickets, evidence, and a
tamper-evident audit chain.

> This repository is a portfolio lab. It cannot change real Active Directory,
> endpoints, firewalls, EDR platforms, cloud accounts, SIEM systems, or ITSM
> tools. Every response result is explicitly marked `simulated: true`.

## 1. What it is

SOC analysts often receive an alert and then perform several manual steps:
identify the affected asset, choose a response playbook, request approval,
disable an account or isolate a host, open a ticket, verify the outcome, and
record evidence. Manual execution can be slow, inconsistent, and difficult to
audit.

Mini-SOAR demonstrates a controlled alternative:

```text
Detection Alert
    -> Stable Finding
    -> Versioned Playbook
    -> Role-gated Approval
    -> Dry-run Mock Response
    -> Independent Verification
    -> Evidence and Audit
    -> Closure
```

The MVP includes three response scenarios:

| Alert | Playbook | Simulated response |
|---|---|---|
| Brute force | `PB-BF-001` | Disable a synthetic account and create a local ticket |
| Privilege escalation | `PB-PE-001` | Create a local incident ticket for analyst review |
| Malware-like activity | `PB-ML-001` | Isolate a synthetic host and create a local ticket |

Unknown alert kinds are routed to manual review and cannot call an adapter.

## 2. How it works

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

### State machine

```mermaid
stateDiagram-v2
    [*] --> PendingApproval
    PendingApproval --> Rejected
    PendingApproval --> Approved
    Approved --> Planned
    Planned --> PendingVerification: dry-run mock actions complete
    PendingVerification --> Verified: independent checks pass
    PendingVerification --> ManualReview: verification fails
    Verified --> Closed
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
Approval is bound to playbook version and action hash
No closure before verification
Replay does not create a second finding or action
Live execution is blocked in code
```

The full architecture and implementation order are documented in
[`docs/blueprint.md`](docs/blueprint.md).

## 3. Commands used

Python 3.10 or later is required. The workflow core uses only the Python
standard library. The optional proof screenshot renderer uses Pillow:

```powershell
pip install -e ".[proof]"
```

### Run the complete concept demo

```powershell
python -m mini_soar.cli --db runtime/demo.db demo `
  --alert sample_data/brute-force-alert.json `
  --output runtime/evidence/brute-force-demo
```

Expected summary:

```text
status: closed
simulated: true
audit.valid: true
evidence files: 9
```

### Run each lifecycle step manually

```powershell
python -m mini_soar.cli --db runtime/manual.db init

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

### Inspect state and export evidence

```powershell
python -m mini_soar.cli --db runtime/manual.db show --finding <finding-id>

python -m mini_soar.cli --db runtime/manual.db export-evidence `
  --finding <finding-id> `
  --output runtime/evidence/manual

python -m mini_soar.cli --db runtime/manual.db audit-verify
```

### Try the other scenarios

```powershell
python -m mini_soar.cli --db runtime/privilege.db demo `
  --alert sample_data/privilege-escalation-alert.json `
  --output runtime/evidence/privilege-demo

python -m mini_soar.cli --db runtime/malware.db demo `
  --alert sample_data/malware-alert.json `
  --output runtime/evidence/malware-demo
```

## 4. Evidence that it works

The automated validation covers:

- a complete brute-force response lifecycle;
- alert replay without duplicate findings;
- rejection of changed payloads that reuse an existing alert identity;
- ISO-8601 validation for detection timestamps;
- unsupported alerts routed to manual review;
- rejection of non-synthetic environments;
- risk-owner and role-based approval restrictions;
- approval required before planning;
- hard failure for live execution;
- response worker and verifier separation;
- closure restricted to the successful verifier;
- mock host isolation and ticket creation;
- sanitized evidence manifests with relative paths;
- audit-chain tampering detection;
- verification failure preventing closure.

Run the checks:

```powershell
python -m compileall -q mini_soar tests scripts
python -m unittest discover -v
python scripts/generate_debug_proof.py --output docs/evidence/debug-validation
```

Current local concept validation:

```text
25 tests - OK
Python compile check - OK
Three end-to-end playbooks - closed
Four negative security controls - blocked/detected
Audit chains - valid
Proof manifest - relative filenames only
```

### Actual debug-validation screenshots

![Actual Mini-SOAR debug validation overview](docs/evidence/debug-validation/01-debug-validation-overview.png)

This image is rendered from a fresh local execution of the 20-test suite and
all three response scenarios. The underlying machine-readable result is
[`proof-report.json`](docs/evidence/debug-validation/proof-report.json).

![Actual Mini-SOAR negative security controls](docs/evidence/debug-validation/02-security-boundaries.png)

This image records the real exceptions and integrity result produced when the
proof runner attempted live execution, changed an existing alert payload,
used a different closer, and modified the audit chain.

Sanitized sample evidence is stored in
[`docs/evidence/concept-validation/`](docs/evidence/concept-validation/).
Reproducible debug evidence is stored in
[`docs/evidence/debug-validation/`](docs/evidence/debug-validation/).
It proves the local simulated workflow, not a live security response against
real infrastructure.

## 5. What problem it solves

Mini-SOAR closes the portfolio gap between detection and response:

```text
LogWatcher / SOC-Homelab detects
    -> Mini-SOAR coordinates an approved simulated response
    -> SentinelGRC receives evidence for governance and closure
```

It demonstrates how an organization can reduce inconsistent manual response
while preserving human authority and auditability:

- the analyst sees one stable finding rather than duplicate alerts;
- the response is selected from reviewed playbooks;
- the approver reviews the exact action hash;
- the worker can run only allowlisted mock adapters;
- the verifier independently checks the resulting state;
- the audit record shows who decided, executed, verified, and closed;
- failures remain visible instead of producing a false closure.

## Safety model

The safety boundary is enforced by implementation and tests:

- `environment` must equal `synthetic-lab`;
- `execute(..., dry_run=False)` raises an error;
- adapters operate only on SQLite mock stores;
- there are no AD, EDR, firewall, cloud, SIEM, SMTP, or ITSM clients;
- actor identity is supplied to explicit workflow operations and cannot be
  taken from an alert payload;
- the CLI derives a concept role from its code-owned demo actor map; this is
  a portfolio control only and is not production authentication;
- approval expires and is bound to the action hash;
- a changed payload cannot reuse an existing alert identity as a benign replay;
- only the successful verifier can close a verified finding;
- raw alert fields are treated as evidence, never as commands;
- evidence excludes credentials and uses relative manifest paths.

See [`docs/security-model.md`](docs/security-model.md) for abuse cases and
production-boundary requirements.

## Repository structure

```text
Mini-SOAR/
├── mini_soar/
│   ├── models.py          # validation and deterministic identity
│   ├── playbooks.py       # allowlisted response policy
│   ├── store.py           # SQLite state and audit chain
│   ├── adapters.py        # simulation-only actions
│   ├── service.py         # governed lifecycle
│   └── cli.py             # operational entrypoint
├── config/
│   └── response-playbooks.json
├── sample_data/
│   ├── brute-force-alert.json
│   ├── privilege-escalation-alert.json
│   └── malware-alert.json
├── tests/
├── docs/
│   ├── blueprint.md
│   ├── security-model.md
│   ├── runbook.md
│   └── evidence/concept-validation/
└── .github/workflows/ci.yml
```

## Production boundary

This repository is a portfolio concept, not a deployable enterprise SOAR.
A real deployment would additionally require authenticated OIDC/SSO identities,
MFA, PostgreSQL, durable queues, managed secrets, TLS, rate limiting, immutable
evidence storage, EDR/AD/ITSM integrations, rollback design, monitoring,
backup/restore testing, incident runbooks, and independent security assessment.

Those production integrations are intentionally absent from this MVP.
