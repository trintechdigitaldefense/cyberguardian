# Dependency and Container Supply-Chain Controls

## CI controls

- `pip-audit` checks the pinned Python runtime dependency tree against published vulnerability advisories. HIGH/CRITICAL Python advisories fail CI.
- Trivy scans all four distinct production images for HIGH and CRITICAL OS and language-library vulnerabilities. Findings fail CI whether or not a vendor fix exists. Any exception requires a time-limited risk acceptance signed by the owner and an independent reviewer.
- CycloneDX SBOMs are generated for the Python runtime environment and each production image and retained as GitHub Actions artifacts for 90 days.
- Dependabot checks Python dependencies, Docker base-image tags and GitHub Actions weekly. Updates require review and CI; automated updates are not auto-merged.

## Findings and remediation

The initial Python audit found 36 advisory entries across outdated python-dotenv, Jinja2, python-multipart and Starlette pins. Those direct dependencies and the compatible FastAPI release were upgraded.

The first container scan found a HIGH Debian libzstd1 advisory and 47 HIGH findings associated with the Debian 13 util-linux package set. Debian's security tracker marks the relevant util-linux issues as fixed/not affected in Bookworm but vulnerable in Trixie, and lists the Bookworm libzstd security fix. The production Dockerfiles therefore use the maintained `python:3.12-slim-bookworm` base and explicitly upgrade libzstd1 and util-linux packages. CI asserts the installed package versions before Trivy scanning.

References:
- [Debian CVE-2026-76642 tracker](https://security-tracker.debian.org/tracker/CVE-2026-76642)
- [Debian CVE-2026-78408 tracker](https://security-tracker.debian.org/tracker/CVE-2026-78408)
- [Debian CVE-2026-124851 tracker](https://security-tracker.debian.org/tracker/CVE-2026-124851)

## Remaining work

Direct Python dependencies are pinned, but complete transitive hash-locked installation is handled separately in PR #26. Until that PR is merged and its exact-head CI passes, do not claim the dependency install is fully reproducible.

CI records the multi-architecture manifest digest and builds with `--pull`; the immutable digest is not yet pinned in the Dockerfiles. That remains a release gate until the verified digest is reviewed and adopted.

## Release rule

A green CI run is evidence for the exact commit only. It does not replace operational backup/restore evidence, physical drills, staffed monitoring, or supervised pilot acceptance.
