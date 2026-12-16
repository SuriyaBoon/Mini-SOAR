# Concept Demo Runbook

## Purpose

Validate the complete simulated response workflow and produce sanitized
evidence for portfolio review.

## Run

From the repository root:

```powershell
python -m compileall -q mini_soar tests
python -m unittest discover -v

python -m mini_soar.cli --db runtime/demo.db demo `
  --alert sample_data/brute-force-alert.json `
  --output runtime/evidence/brute-force-demo

python -m mini_soar.cli --db runtime/demo.db audit-verify

python scripts/generate_debug_proof.py `
  --output docs/evidence/debug-validation
```

Use a fresh database for each demo scenario.

## Expected evidence

- Finding status is `closed`.
- Every action result contains `simulated: true`.
- The account state changes only in the SQLite mock store.
- The worker and verifier actor IDs differ.
- Audit verification reports `valid: true`.
- `SHA256SUMS.txt` contains relative filenames only.
- `export-evidence` returns `finding_id` and `manifest_sha256` (the SHA-256 digest of
  `SHA256SUMS.txt`) for downstream `SentinelGRC` `--expected-manifest-sha256` pinning.
- The debug proof contains raw test output, a JSON report, two PNG screenshots,
  and a checksum manifest generated from the same run.

## Safety warning

The demo does not prove live AD, EDR, firewall, Elastic, cloud, or ticketing
integration. Do not represent the generated package as production incident
evidence.
