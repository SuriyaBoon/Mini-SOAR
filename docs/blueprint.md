# Mini-SOAR MVP Blueprint

## Positioning

Sentinel Mini-SOAR is an approval-driven security response orchestration
concept for safe, auditable incident handling. It demonstrates orchestration
and governance without connecting to production systems.

## 1. Scope

```text
Alert -> Normalize -> Finding -> Playbook -> Approval -> Plan
      -> Dry-run Mock Action -> Verification -> Evidence -> Close
```

In scope: three synthetic alert scenarios, stable identity, role-gated
approval, versioned playbooks, mock adapters, SQLite state, independent
verification, tickets, evidence, retry-safe idempotency, and audit integrity.

Out of scope: live endpoint, identity, network, cloud, SIEM, EDR, email, and
ITSM changes.

## 2. Component diagram

```mermaid
flowchart LR
    A["Synthetic Alert"] --> N["Normalizer"]
    N --> F["Stable Finding"]
    F --> P["Playbook Registry"]
    P --> G["Approval Gate"]
    G --> R["Response Plan"]
    R --> W["Dry-run Worker"]
    W --> M["Mock Adapter"]
    M --> V["Independent Verification"]
    V --> E["Evidence and Audit"]
    E --> C["Closure"]
```

## 3. Playbooks

| ID | Trigger | Actions | Approval role |
|---|---|---|---|
| `PB-BF-001` | Brute force | Mock disable account, mock ticket | Security responder or manager |
| `PB-PE-001` | Privilege escalation | Mock ticket | Security manager |
| `PB-ML-001` | Malware-like alert | Mock host isolation, mock ticket | Security manager |

## 4. Detailed sequence

```mermaid
sequenceDiagram
    actor Analyst
    participant S as Mini-SOAR
    actor Approver
    participant W as Worker
    participant M as Mock Store
    actor Verifier
    participant A as Audit Chain

    Analyst->>S: Ingest synthetic alert
    S->>S: Normalize and deduplicate
    S->>S: Match playbook and action hash
    S->>Approver: Request exact-plan approval
    Approver->>S: Approve or reject
    S->>W: Create dry-run plan
    W->>M: Apply simulated state transition
    W->>A: Record result with simulated true
    W->>Verifier: Submit post-condition evidence
    Verifier->>S: Pass or fail
    S->>A: Record verification and closure
```

## 5. State model

```text
pending_approval
approved | rejected
planned
pending_verification
verified | manual_review
closed
```

Illegal transitions are rejected. Approval is bound to the playbook version
and action hash. A worker cannot verify its own response.

## 6. Data model

```text
alerts             canonical source event and payload hash
findings           risk owner, severity, status, playbook, action hash
approvals          actor, role, decision, reason, expiry
plans              allowlisted actions, mode, environment
action_results     adapter, before/after state, simulated flag
verifications      independent checks and result
tickets            local incident lifecycle
mock_accounts      synthetic account state
mock_assets        synthetic network state
audit_events       previous hash, event hash, actor, event type
```

## 7. Role model

| Role | Capability |
|---|---|
| Detection source | Submit alert |
| SOC analyst | Triage and plan |
| Risk owner | Own finding; cannot self-approve |
| Security approver | Approve exact response hash |
| Response worker | Execute mock actions |
| Verifier | Verify post-condition independently |
| Auditor | Review evidence read-only |

## 8. Adapter contract

```python
class ActionAdapter:
    def execute(self, store, context):
        """Return deterministic before_state and after_state."""
```

Only `mock_disable_account`, `mock_isolate_host`, and `mock_create_ticket` are
allowlisted. The service rejects non-dry-run execution before adapter lookup.

## 9. Failure handling

| Failure | Result |
|---|---|
| Exact duplicate alert | Return the existing finding and audit the replay |
| Unknown alert | Manual review, no adapter |
| Unauthorized approver | Rejected and audited |
| Expired approval | Plan or execution blocked |
| Hash mismatch | Reassessment required |
| Verification failure | Manual review, no closure |
| Audit modification | Integrity verification fails |

## 10. Evidence package

```text
alert.json
finding.json
approval.json
response-plan.json
action-results.json
verification.json
ticket.json
audit-events.json
SHA256SUMS.txt
```

## 11. Definition of done

The MVP is complete when all three scenarios run against synthetic state, an
unauthorized or expired approval cannot execute, replay is idempotent, live
execution is blocked, independent verification controls closure, and the
evidence package passes its hash and audit checks.

## 12. Build order

1. Contracts and state machine.
2. SQLite workflow store and audit chain.
3. Alert normalization and deterministic identity.
4. Playbook matching and action hashes.
5. Approval and separation of duties.
6. Mock adapters and synthetic stores.
7. Verification, ticket, and closure.
8. Evidence export and tests.
9. CLI demo, README, and CI.
