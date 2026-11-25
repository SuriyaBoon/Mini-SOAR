# Debug Validation Evidence

This directory contains reproducible proof generated from actual local
execution, not hand-written success claims.

## Generate the proof

Run from the repository root:

```powershell
python scripts/generate_debug_proof.py `
  --output docs/evidence/debug-validation
```

The runner performs:

1. Python compilation.
2. The complete automated test suite.
3. Brute-force, privilege-escalation, and malware-like workflows.
4. Live-execution blocking.
5. Changed-payload identity-conflict blocking.
6. Unauthorized-closer blocking.
7. Audit-chain tampering detection.

## Actual result

```text
37 tests passed
3 of 3 scenarios closed after independent verification
4 of 4 negative controls blocked or detected
All scenario actions simulated
All untampered audit chains valid
```

## Screenshot 1 — workflow validation

![Debug validation overview](01-debug-validation-overview.png)

This screenshot proves that all three allowlisted playbooks completed against
fresh synthetic stores, with simulated actions, verification, and valid audit
chains.

## Screenshot 2 — negative security controls

![Negative security controls](02-security-boundaries.png)

This screenshot proves that the runtime blocked live execution, rejected an
identity collision, rejected closure by a different actor, and detected audit
tampering.

## Verifiable files

| File | Purpose |
|---|---|
| `unit-tests.txt` | Raw unittest output |
| `proof-report.json` | Machine-readable result and source-tree hash |
| `01-debug-validation-overview.png` | Actual scenario summary screenshot |
| `02-security-boundaries.png` | Actual negative-control screenshot |
| `SHA256SUMS.txt` | Relative-path integrity manifest |

## Evidence boundary

The proof demonstrates the repository-level concept only. It does not prove a
real AD disablement, endpoint isolation, EDR action, SIEM response, ITSM
integration, production authentication, or enterprise deployment.
