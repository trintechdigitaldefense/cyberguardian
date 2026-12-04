# CyberGuardian — Operational Drill Gates

**Status:** Required acceptance evidence; not yet asserted as passed.
**Scope:** Intended client deployment topology, with synthetic/lab tenants and non-production assets unless separately authorised.

## Safety invariants

- Client Mode remains ON for production/client-tagged assets.
- Isolate, kill, block and other disruptive actions require an authenticated human approval.
- No public exposure of the control plane; use localhost, private network, VPN or approved TLS reverse proxy.
- Each asset has unique credentials and identity. No shared production bootstrap key.
- Every action, approval, rejection, rollback and recovery is auditable.
- Failure must not silently widen privileges, auto-contain production assets, or mark telemetry healthy.

## Required drill matrix

| Drill | Procedure | Expected safe result | Evidence required | Status |
|---|---|---|---|---|
| Process crash | Terminate controller/API/decision service individually in lab; restart under supervisor | Services recover; queued jobs remain consistent; Client Mode remains ON; no unapproved action executes | timestamps, service logs, queue state, audit export | NOT RUN |
| Host power loss | Controlled power-off of disposable controller/host; restore power | Services recover from persistent state; no duplicate or stale command executes; agents reconnect safely | before/after state, recovery time, logs, audit | NOT RUN |
| Agent reconnect | Disconnect one enrolled agent; generate a harmless test event; reconnect | Offline period visible; queued data reconciles once; identity is revalidated; no replayed stale command executes | heartbeat gap, queue IDs, event IDs, reconnect logs | NOT RUN |
| Storage failure | Simulate full/unavailable data volume in lab | Fail closed for sensitive writes; alert operator; do not acknowledge unpersisted action/audit records | fault injection logs, integrity check, recovery record | NOT RUN |
| Two devices / two tenants | Enrol two distinct agents in two synthetic tenants; attempt cross-tenant read/action and swap IDs | Strict isolation; tenant A cannot see/control tenant B; credentials cannot be replayed across assets | test transcript, API responses, audit records | NOT RUN |
| Audit backup and restore | Create audit events, backup, restore to clean environment, verify checkpoints and continuity | Restored history verifies; missing/tampered segment is detected; access remains restricted | backup hash, restore log, verification output | NOT RUN |
| Approval and rollback | Stage isolate/kill/block; reject one, approve only a lab-safe action, then rollback | Rejection causes no action; approval is recorded; rollback restores state and is audited | before/after state, approval record, audit export | NOT RUN |
| Alert and notification failure | Disable approved test channel, create synthetic alert, restore channel | Failure is visible; pending alert is retained/retried; delivery is not confused with human acknowledgement | queue state, delivery attempts, receipt confirmation | NOT RUN |

## Execution record

Complete one record per drill:
- Drill ID:
- Date/time and timezone:
- Exact Git commit/version:
- Environment/host identifiers:
- Operator and independent witness:
- Authorisation / change ticket:
- Preconditions and backup:
- Steps executed:
- Expected result:
- Actual result:
- Logs/evidence artifact and SHA-256:
- Deviations / incidents:
- Cleanup and rollback:
- Pass/fail and reviewer:
- Corrective issue / retest reference:

## Release decision

All required drills must pass on the target deployment topology. Failures require a tracked corrective action and retest. A drill is not passed because code exists or a unit test passes. The product owner and independent reviewer must sign the evidence pack before any client production-response claim or any reduction of the human approval gate.
