# CyberGuardian backup and restore operations

## Purpose and limits

CyberGuardian data contains credentials, session state, gateway and dashboard databases, audit ledgers, issue memory, worker state and lock files. A recovery point must capture the complete data directory, not just one SQLite database.

The backup utility does not stop services. The operator must stop all API, dashboard, decision-service, NAD processor and outbox-worker processes first. The command requires an explicit --services-stopped attestation and also refuses when known local service ports or matching host processes remain active. Verify the Compose project has no running containers as an additional operator check.

## Create a backup

Use a dedicated private destination on independently administered, encrypted storage mounted on the Linux host. Do not use a directory inside the repository or inside the live data directory.

For Compose, first stop the project without deleting its bind-mounted data:

```bash
docker compose -p "$CG_COMPOSE_PROJECT" -f deploy/docker/docker-compose.yml stop
docker compose -p "$CG_COMPOSE_PROJECT" -f deploy/docker/docker-compose.yml ps
```

Confirm no CyberGuardian service or worker is running. Then create the backup:

```bash
CG_DATA_DIR=/var/lib/cyberguardian \
CG_COMPOSE_PROJECT=cyberguardian \
CG_BACKUP_SERVICES_STOPPED=YES \
  ./scripts/backup_db.sh /mnt/encrypted-offhost-backups
```

The wrapper invokes scripts/backup_data.py, which:
- refuses if known API/dashboard/decision/NAD ports or matching host processes remain active;
- verifies SQLite integrity and the audit-ledger hash chain before archiving;
- rejects symlinks and special files in the data tree;
- archives the complete directory and writes a SHA-256 manifest;
- uses owner-only permissions for the archive and manifest;
- never deletes older backups or overwrites an existing backup.

The script does not encrypt the archive itself or upload it. The destination must be an encrypted, access-controlled, separately administered/off-host mount. Transfer the archive and manifest through the organization's approved process. Keep the manifest/checksum and signed audit checkpoint evidence in an independent administrative location.

## Restore to a new path

Never restore over the active data directory. Restore to a new, empty path on a controlled recovery host:

```bash
python3 scripts/restore_data.py \
  --archive /mnt/encrypted-offhost-backups/cyberguardian-data-YYYYMMDDTHHMMSSZ.tar.gz \
  --manifest /mnt/encrypted-offhost-backups/cyberguardian-data-YYYYMMDDTHHMMSSZ.tar.gz.manifest.json \
  --destination /var/lib/cyberguardian-restore-test \\
  --runtime-uid 10001 --runtime-gid 10001
```

The restore utility verifies the archive SHA-256, rejects traversal paths and special files, refuses an existing destination, verifies every restored file hash, runs SQLite integrity checks, and verifies the audit ledger before publishing the restored directory. Files are restored with restrictive owner-only permissions and assigned to the container runtime UID/GID (10001 by default). Run the restore as root to assign that ownership, or run it as the target UID/GID.

After restoration:
1. Compare the reported database set, audit record count and ledger head with the backup manifest.
2. Verify the separately exported signed audit checkpoint using its independently stored key.
3. Review ownership and the private .env file separately; secrets are not stored in the repository.
4. Run the application acceptance checklist against the restored copy before switching any deployment to it.
5. Keep the original data directory untouched until the recovery decision is approved.

## Automated and operational evidence

CI tests use synthetic SQLite databases, credentials and an audit ledger to exercise archive creation, restore, file-hash verification, database integrity, audit-chain integrity, tamper rejection and no-overwrite behavior.

**Not yet proven by CI:** off-host transfer, encryption at rest, separate administrator access, retention policy, real-host restore time, and recovery-point/recovery-time objectives. Those require a controlled Linux recovery host and an independently administered storage destination. Record the operator, independent witness, source/target identifiers, timestamps, hashes and restore evidence in the R4 drill register.

## Legacy backup behavior

The old single-database copy fallback is disabled. scripts/backup_db.sh is now a guarded wrapper for the complete offline data backup. Do not use cp as a substitute for a consistent SQLite backup or a full data-directory recovery point.
