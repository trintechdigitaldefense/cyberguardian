# Dependency and Container Supply-Chain Controls

## CI controls

- `pip-audit` checks the pinned Python runtime dependency tree against published vulnerability advisories. HIGH/CRITICAL Python advisories fail the job unless the dependency is updated or a documented, time-limited exception is approved.
- Trivy scans all four distinct production images for HIGH and CRITICAL OS and language-library vulnerabilities. HIGH/CRITICAL findings fail CI whether or not a vendor fix is available. Any exception requires a documented, time-limited risk acceptance signed by the owner and independent reviewer.
- CycloneDX SBOMs are generated for the Python runtime environment and each production image and retained as GitHub Actions artifacts for 90 days.
- Dependabot checks Python dependencies, Docker base-image tags and GitHub Actions weekly. Updates still require review and CI; automated updates are not auto-merged.

## Current dependency model and remaining work

Runtime requirement files pin direct dependencies to exact versions. The initial audit found 36 advisory entries across four outdated packages (python-dotenv, Jinja2, python-multipart and Starlette). FastAPI/Starlette and those packages were upgraded to patched versions while preserving the Python 3.10 test target. The exact-head audit must be rerun to confirm the full resolved dependency tree is clear. They do not yet provide a complete transitive hash-locked install. A future lockfile change must generate and commit resolver-complete lockfiles with artifact hashes, install using hash-checking mode, and pass the full Python and Docker matrix before replacing the current requirements installation.

Base images currently use the maintained `python:3.12-slim` tag with `docker build --pull`; Dependabot and Trivy provide update and vulnerability signals. Immutable digest pinning remains a separate reviewed change so the exact multi-architecture digest can be verified and refreshed through an explicit update process.

## Release interpretation

An empty scanner report is evidence about the scanned dependency and image versions at that run's timestamp. It is not proof that the application is vulnerability-free. Retain the SBOMs, scanner database timestamp, exact image digests and CI run with the release evidence. Review new findings, transitive dependency changes, base-image changes and action updates before deployment.
