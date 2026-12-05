# Dependency and Container Supply-Chain Controls

## Enforced CI controls

- Runtime and test dependencies are installed from resolver-complete, per-Python-version lockfiles with SHA-256 artifact hashes. CI uses `pip install --require-hashes`; Docker images use service-specific hash locks.
- A lock-freshness matrix regenerates each lock with the pinned pip-tools version and fails if the committed lock differs from its direct requirement input.
- `pip-audit` audits the locked runtime and test dependency trees. HIGH/CRITICAL Python advisories fail CI.
- Trivy scans all four production images for HIGH and CRITICAL OS and language-library vulnerabilities. Findings fail CI whether or not a vendor fix exists. Any exception requires a time-limited risk acceptance signed by the owner and an independent reviewer.
- CycloneDX SBOMs are generated for the Python runtime environment and each production image and retained as GitHub Actions artifacts for 90 days.
- Dependabot checks Python dependencies, Docker base-image tags and GitHub Actions weekly. Updates require review and CI; automated updates are not auto-merged.

## Lockfile map

- `requirements.txt` is the reviewed runtime dependency input.
- `requirements-py310.lock`, `requirements-py311.lock`, and `requirements-py312.lock` lock the complete runtime tree for the supported Python test matrix.
- `requirements-dev.txt` contains test-only dependencies; matching `requirements-dev-py*.lock` files include all transitive hashes.
- Each production service directory contains a `requirements.lock` used by its Dockerfile.

Regeneration instructions are in `docs/DEPENDENCY_LOCKING.md`. Do not hand-edit generated locks. A direct dependency update must include refreshed locks and a passing lock-freshness check.

## Base image policy and CVE remediation

Production images use `python:3.12-slim-bookworm`. The first Debian 13 scan exposed a cluster of HIGH util-linux findings; Debian's tracker marks the relevant util-linux code as fixed/not affected in Bookworm but vulnerable in Trixie. The Bookworm base is therefore intentional, not a scanner workaround. The Dockerfiles explicitly upgrade libzstd1 and util-linux packages, and CI asserts their installed versions before Trivy scans.

References:
- [Debian CVE-2026-76642 tracker](https://security-tracker.debian.org/tracker/CVE-2026-76642)
- [Debian CVE-2026-78408 tracker](https://security-tracker.debian.org/tracker/CVE-2026-78408)
- [Debian CVE-2026-124851 tracker](https://security-tracker.debian.org/tracker/CVE-2026-124851)

CI records the multi-architecture manifest digest and builds with `--pull`; the immutable digest is not yet pinned in the Dockerfiles. That remains a release gate until the verified digest is reviewed and adopted.

## Release rule

A green CI run is evidence for the exact commit only. It does not replace operational backup/restore evidence, physical drills, staffed monitoring, or supervised pilot acceptance.
