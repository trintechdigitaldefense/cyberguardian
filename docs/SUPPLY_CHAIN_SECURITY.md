# Dependency and Container Supply-Chain Controls

## CI controls

- `pip-audit` checks the pinned Python runtime dependency tree against published vulnerability advisories. HIGH/CRITICAL Python advisories fail CI.
- Trivy scans all four distinct production images for HIGH and CRITICAL OS and language-library vulnerabilities. Findings fail CI whether or not a vendor fix exists. Any exception requires a time-limited risk acceptance signed by the owner and an independent reviewer.
- CycloneDX SBOMs are generated for the Python runtime environment and each production image and retained as GitHub Actions artifacts for 90 days.
- Dependabot checks Python dependencies, Docker base-image tags and GitHub Actions weekly. Updates require review and CI; automated updates are not auto-merged.

## Findings and remediation

The initial Python audit found 36 advisory entries across outdated python-dotenv, Jinja2, python-multipart and Starlette pins. Those direct dependencies and the compatible FastAPI release were upgraded. The first container scan found a HIGH Debian libzstd1 advisory. All four Dockerfiles explicitly upgrade the package, and CI asserts the installed version before scanning.

## Remaining work

Direct Python dependencies are pinned, but complete transitive hash-locked installation is handled separately in PR #26. Until that PR is merged and its exact-head CI passes, do not claim the dependency install is fully reproducible.

Production images use the maintained `python:3.12-slim` tag. CI records the multi-architecture manifest digest and builds with `--pull`; the immutable digest is not yet pinned in the Dockerfiles. That remains a release gate until the verified digest is reviewed and adopted.

## Release rule

A green CI run is evidence for the exact commit only. It does not replace operational backup/restore evidence, physical drills, staffed monitoring, or supervised pilot acceptance.
