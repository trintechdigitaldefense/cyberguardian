# Dependency and Container Supply-Chain Controls

## CI controls

- `pip-audit` checks the pinned Python runtime dependency tree against published vulnerability advisories. HIGH/CRITICAL Python advisories fail CI.
- Trivy scans all four distinct production images for HIGH and CRITICAL OS and language-library vulnerabilities. Findings fail CI whether or not a vendor fix exists. Any exception requires a time-limited risk acceptance signed by the owner and an independent reviewer.
- CycloneDX SBOMs are generated for the Python runtime environment and each production image and retained as GitHub Actions artifacts for 90 days.
- Dependabot checks Python dependencies, Docker base-image tags and GitHub Actions weekly. Updates require review and CI; automated updates are not auto-merged.

## Findings and remediation

The initial Python audit found 36 advisory entries across outdated python-dotenv, Jinja2, python-multipart and Starlette pins. Those direct dependencies and the compatible FastAPI release were upgraded.

The first container scans found HIGH/CRITICAL findings in Debian Trixie and Bookworm system packages. The production images are now being tested on the Ubuntu 24.04 LTS base, with Python 3.12 installed from the Ubuntu archive and all available package security updates applied during image build. CI asserts the Ubuntu release, the fixed util-linux version, the fixed gzip version, and the Python runtime version before Trivy scanning.

Ubuntu's security tracker marks util-linux CVE-2026-53613 fixed in Ubuntu 24.04, gzip CVE-2026-41992 fixed in Ubuntu 24.04, and zlib CVE-2023-45853 not affected for the Ubuntu zlib package. The SQLite CVE-2025-7458 affected version range is not in the Ubuntu 24.04 release. The newer libzstd CVE-2026-124851 is marked "needs evaluation" by Ubuntu; it is not suppressed and remains subject to the exact-image Trivy scan.

References:
- [Ubuntu util-linux CVE-2026-53613](https://ubuntu.com/security/CVE-2026-53613)
- [Ubuntu gzip USN-8512-1](https://ubuntu.com/security/notices/USN-8512-1)
- [Ubuntu zlib CVE-2023-45853](https://ubuntu.com/security/CVE-2023-45853)
- [Ubuntu SQLite CVE-2025-7458](https://ubuntu.com/security/CVE-2025-7458)
- [Ubuntu libzstd CVE-2026-124851](https://ubuntu.com/security/CVE-2026-124851)

## Remaining work

Direct Python dependencies are pinned, but complete transitive hash-locked installation is handled separately in PR #26. Until that PR is merged and its exact-head CI passes, do not claim the dependency install is fully reproducible.

All four Dockerfiles pin the multi-architecture Ubuntu 24.04 manifest digest recorded in `BASE_IMAGE_DIGEST.txt`. CI verifies that the current Ubuntu 24.04 tag still resolves to that digest and that every Dockerfile uses the same pinned reference. When Ubuntu publishes a new base image, maintainers must review the updated digest, update the digest file and all four Dockerfiles together, then rerun the full scan.

## Release rule

A green CI run is evidence for the exact commit only. It does not replace operational backup/restore evidence, physical drills, staffed monitoring, or supervised pilot acceptance.
