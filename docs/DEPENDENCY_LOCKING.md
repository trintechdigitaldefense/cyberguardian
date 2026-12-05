# Python dependency lock maintenance

## Files

- `requirements.txt`: reviewed runtime direct-dependency inputs.
- `requirements-py310.lock`, `requirements-py311.lock`, `requirements-py312.lock`: complete runtime dependency graphs and artifact hashes for the supported Python versions.
- `requirements-dev.txt` and its per-version lockfiles: test-only dependencies.
- `control-plane/api/requirements.lock`, `control-plane/decision-service/requirements.lock`, `control-plane/nad-processor/requirements.lock`, and `dashboard/requirements.lock`: production image locks, generated with Python 3.12.

## Install policy

CI test jobs install the matching runtime and development locks with `pip install --require-hashes`. Each Dockerfile installs its service lock with the same hash enforcement. Direct `requirements.txt` files are inputs for maintainers and are not installed directly by production Docker builds.

## Regeneration

Use pip-tools 7.7.0 and the matching Python version. Example for Python 3.10:

```bash
python -m pip install pip-tools==7.7.0
pip-compile --generate-hashes --allow-unsafe --output-file requirements-py310.lock requirements.txt
pip-compile --generate-hashes --allow-unsafe --output-file requirements-dev-py310.lock requirements-dev.txt
```

Repeat under Python 3.11 and 3.12 for the matching root lockfiles. Under Python 3.12, also regenerate each service lock:

```bash
pip-compile --generate-hashes --allow-unsafe --output-file control-plane/api/requirements.lock control-plane/api/requirements.txt
pip-compile --generate-hashes --allow-unsafe --output-file control-plane/decision-service/requirements.lock control-plane/decision-service/requirements.txt
pip-compile --generate-hashes --allow-unsafe --output-file control-plane/nad-processor/requirements.lock control-plane/nad-processor/requirements.txt
pip-compile --generate-hashes --allow-unsafe --output-file dashboard/requirements.lock dashboard/requirements.txt
```

Do not use `--upgrade` for routine freshness checks. Existing lock versions are reused; intentional transitive upgrades must be reviewed as a dependency change, audited, and tested. Commit direct-input and generated-lock changes together. CI fails if the generated result differs from the committed lock.

## Review requirements

Review package names, versions, environment markers and hashes. Run the full Python matrix, pip-audit, all four image builds/scans, and SBOM generation. A lockfile is not proof that a dependency is safe; it makes the selected artifacts reproducible and tamper-evident during installation.
