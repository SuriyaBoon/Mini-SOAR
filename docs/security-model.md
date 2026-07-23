# Security Model

## Trust boundary

Alert payloads are untrusted evidence. They may identify an account, host, or
source IP, but they cannot select an approver, provide executable commands, or
invoke an adapter directly.

## Enforced controls

- Only `synthetic-lab` input is accepted.
- Live execution raises before any adapter is called.
- Adapter names come from versioned code-owned playbooks.
- Approval is bound to finding ID, playbook version, and action hash.
- Risk owner cannot approve the same finding.
- Response worker cannot verify the same response.
- Verification is required before closure.
- Stable identities prevent duplicate findings and actions.
- Audit events are chained with SHA-256.
- Evidence manifests use relative filenames.

## Abuse cases

| Abuse case | Control |
|---|---|
| Alert injects a command | Alert fields are never executed |
| Caller claims to be approver | Approval uses explicit actor and role checks |
| Old approval reused | Expiry and action-hash binding |
| Playbook changed after approval | Hash mismatch blocks planning/execution |
| Existing alert identity reused with changed content | Payload-hash conflict is rejected and audited |
| Worker self-verifies | Actor separation check |
| Different actor closes a verified finding | Closure is restricted to the successful verifier |
| Replay triggers response twice | Stable identity and unique action results |
| Evidence edited | Audit-chain and checksum verification |
| Production target submitted | Environment boundary rejects it |

## Production boundary

This concept deliberately omits real control-plane clients and credentials.
Production use would require centralized identity, authorization, secrets,
durable infrastructure, immutable evidence storage, monitoring, recovery,
change management, and independent assessment.
