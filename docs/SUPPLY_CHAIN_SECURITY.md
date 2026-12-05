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

Production images use the multi-architecture `ubuntu:24.04` image pinned to the digest in `BASE_IMAGE_DIGEST.txt`. Python 3.12 is installed from the Ubuntu archive into an isolated virtual environment, and image builds apply available OS security updates. CI verifies that the current Ubuntu 24.04 tag still resolves to the recorded digest, that all four Dockerfiles use that exact reference, and that the installed util-linux/gzip versions meet the security minimums.

Ubuntu's security tracker marks util-linux CVE-2026-53613 fixed in Ubuntu 24.04, gzip CVE-2026-41992 fixed in Ubuntu 24.04, and zlib CVE-2023-45853 not affected for the Ubuntu zlib package. The SQLite CVE-2025-7458 affected version range is not in the Ubuntu 24.04 release. The newer libzstd CVE-2026-124851 is marked "needs evaluation" by Ubuntu; it is not suppressed and remains subject to the exact-image Trivy scan.

References:
- [Ubuntu util-linux CVE-2026-53613](https://ubuntu.com/security/CVE-2026-53613)
- [Ubuntu gzip USN-8512-1](https://ubuntu.com/security/notices/USN-8512-1)
- [Ubuntu zlib CVE-2023-45853](https://ubuntu.com/security/CVE-2023-45853)
- [Ubuntu SQLite CVE-2025-7458](https://ubuntu.com/security/CVE-2025-7458)
- [Ubuntu libzstd CVE-2026-124851](https://ubuntu.com/security/CVE-2026-124851)

When Ubuntu publishes a new base image, maintainers must review the multi-architecture manifest digest, update `BASE_IMAGE_DIGEST.txt` and all four Dockerfiles together, then rerun the full scan. A moving tag is never used by the production Dockerfiles.

## Release rule

A green CI run is evidence for the exact commit only. It does not replace operational backup/restore evidence, physical drills, staffed monitoring, or supervised pilot acceptance.
