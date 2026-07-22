# Concept Validation Evidence

This package was generated from the synthetic brute-force scenario:

```powershell
python -m mini_soar.cli --db runtime/concept-validation.db demo `
  --alert sample_data/brute-force-alert.json `
  --output docs/evidence/concept-validation
```

## Result

```text
Finding: FND-5B23B800EA777E69
Playbook: PB-BF-001
Final status: closed
Actions: 2 simulated mock actions
Audit events: 10
Audit integrity: valid
```

## Files

| File | What it proves |
|---|---|
| `alert.json` | Canonical synthetic LogWatcher alert |
| `finding.json` | Stable finding, owner, severity, status, and action hash |
| `approval.json` | Authorized decision bound to the response hash |
| `response-plan.json` | Versioned allowlisted dry-run actions |
| `action-results.json` | Simulated before/after account and ticket state |
| `verification.json` | Independent post-condition checks |
| `ticket.json` | Local incident ticket lifecycle |
| `audit-events.json` | Actor-attributed hash-linked event timeline |
| `SHA256SUMS.txt` | Relative-file integrity manifest |

## Evidence boundary

This package proves only the local concept workflow. It is not evidence of a
real account disablement, host isolation, SIEM response, EDR action, or
production deployment. All identities, IP addresses, assets, and response
states are synthetic.
