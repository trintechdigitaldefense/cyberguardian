# CyberGuardian R4 release closure register

**Current disposition: NO-GO for client deployment and unattended 24-hour operation.**

This register defines the evidence required to close the R4 engineering work and make a supervised pilot acceptance decision. A merged PR, passing CI or a green health endpoint is not a substitute for operational evidence.

## Software change sequence

| Change | PR | Required disposition | Evidence / gate |
|---|---:|---|---|
| Docker health and startup readiness | #22 | Review complete; merge authorization pending | Exact-head CI run 47446277945 passed all six jobs |
| Non-root and read-only container runtime | #23 | Ready for review; stacked on #22 | Exact-head CI run 47447683773 passed all six jobs |
| Dependency audit, image scanning and SBOM | #24 | Draft; CI re-run required after scanner-version correction | pip-audit previously passed; Trivy job must complete on exact head |
| Hash-locked dependency installs | #26 | Draft; lock generation and exact-head CI pending | Python 3.10/3.11/3.12 and per-image resolver-complete hashes; pip install --require-hashes |
| Backup/restore and alert escalation | #25 | Draft; exact-head CI pending | Synthetic backup/restore and webhook tests, full Docker and scanner matrix |

Merge order is #22, then #23, then #24, then #26, then #25. After each merge, retarget the next PR to `r4-operational-drill-runbooks`, rerun the complete CI suite on the updated base, and obtain explicit owner authorization before merging. `main` and R5 remain untouched.

## Operational acceptance gates

| Gate | Required independent evidence | Current state |
|---|---|---|
| Docker runtime hardening | Exact-head CI verifies non-root UID, read-only rootfs, dropped capabilities, no-new-privileges and writable data mount | Implemented; CI passed on PR #23 |
| Dependency and image supply chain | pip-audit clean, Trivy HIGH/CRITICAL scan clean, Python and image SBOM artifacts retained, Dependabot enabled | Implemented; final Trivy run pending |
| Transitive dependency reproducibility | Resolver-complete hash-locked dependency files used by every Docker build and CI job | PR #26 in progress; exact lock verification pending |
| Immutable base image | Multi-architecture Python base manifest digest pinned and updated through reviewed dependency automation | Digest capture/pinning pending |
| Backup creation | Full offline data archive, SQLite integrity, audit-ledger head, manifest and archive hash | Synthetic implementation/tests pending CI |
| Independent backup custody | Encrypted off-host destination under separate administrative control, retention/access evidence, and measured RPO/RTO | Outstanding |
| Restore | Restore to a new disposable Linux data path, file hash verification, SQLite integrity, audit head and runtime UID/GID | Synthetic implementation/tests pending CI; independent-host drill outstanding |
| Monitoring coverage | All four HTTP services, outbox heartbeat/queue, SQLite integrity, audit-ledger integrity and private data permissions | Implemented; CI validation pending |
| Alert delivery | Real HTTPS receiver, successful test event, operator acknowledgement, after-hours escalation and recovery event | Code/tests implemented; real endpoint not configured or verified |
| PROC-02 | Dedicated disposable outbox-worker/container crash and restart; lease recovery, stable event ID, exactly one ledger record | Outstanding physical/controlled lab drill |
| HOST-01 | Disposable host/VM power-loss recovery and database/ledger reconciliation | Outstanding controlled lab drill |
| NET-01/02 | Physical agent network interruption and reconnection | Outstanding controlled lab drill |
| STORE-01 | Disposable storage failure/read-only and recovery | Outstanding controlled lab drill |
| DEV-01 | Two independently enrolled physical agents | Outstanding controlled lab drill |
| TEN-01 | Two-tenant authorization and isolation evidence | Outstanding controlled lab drill |
| AUD-01 | Independently administered backup/restore and post-restore append | Outstanding controlled lab drill |
| External watchdog | Independent monitor confirms the host/timer heartbeat and detects a stopped health-monitor schedule | Outstanding |
| Supervised pilot | 24-hour staffed observation, alert acknowledgement, escalation coverage, recovery and signed operator report | Not started; requires approved client-free lab or pilot scope |

## Controlled drill safety

Do not run physical fault injection on the Android Termux/proot host or a client network. Each drill requires a disposable isolated Linux VM/host, synthetic data, verified backup, named operator and independent witness, drill-specific authorization, stop conditions and evidence storage. Never interrupt the API/controller, host network or storage as a shortcut for PROC-02; PROC-02 is limited to the dedicated disposable outbox worker/container.

## Final closure decision

CyberGuardian can be closed as an engineering project only after all required software changes are merged to R4, the final exact-head CI matrix is green, backup/restore and alert delivery have independent operational evidence, all controlled drills have signed pass records or formally accepted exceptions, and a supervised pilot acceptance review is signed by the owner and independent reviewer.

Until then, keep the release marked **NO-GO**. Do not advertise or deploy it as client-ready or unattended 24/7 protection.
