# Container Runtime Hardening

**Status:** CI validation required on the exact PR head.
**Runtime identity:** UID/GID 10001 (`cyberguardian`).
**Scope:** Docker Compose services only; does not establish production acceptance.

## Runtime controls

The API, dashboard, decision service, NAD processor and outbox worker run as the fixed unprivileged UID/GID 10001. Compose additionally enforces:

- read-only container root filesystem;
- a bounded `/tmp` tmpfs with `noexec` and `nosuid`;
- all Linux capabilities dropped;
- `no-new-privileges`;
- a per-container PID limit;
- the outbox worker remains on `network_mode: none`.

The API and dashboard data paths, and the outbox worker's shared data path, are writable bind mounts. The applications must not write persistent state outside the mounted data directory.

## Persistent data directory preparation

Choose a dedicated absolute host path outside the repository, for example `/var/lib/cyberguardian`. Before first start, an administrator must create it with the runtime identity:

```bash
sudo install -d -o 10001 -g 10001 -m 0700 /var/lib/cyberguardian
```

Set `CG_DATA_HOST_DIR=/var/lib/cyberguardian` in the protected deployment environment. Do not point this variable at a repository checkout, a home directory containing unrelated files, or an existing data directory until its contents and ownership have been reviewed. Never recursively change ownership of an existing production data directory as an installation shortcut.

The directory contains credentials, SQLite databases, audit ledgers, locks, checkpoints and worker heartbeat state. Back it up using the documented consistent-backup procedure. Do not copy a live SQLite database and append-only ledger independently while writes are in progress and assume they form one consistent recovery point.

## Validation

The Compose CI job checks, for all five services:

- configured and effective UID is 10001;
- root filesystem is read-only;
- all Linux capabilities are dropped;
- `no-new-privileges` is active;
- API, dashboard and outbox worker can write to the intended persistent data mount.

The API standalone smoke test runs read-only with a tmpfs, dropped capabilities and no-new-privileges.

## Limitations

These controls do not replace host hardening, secret management, image provenance, dependency hash locks, vulnerability scanning, backup/restore drills, alert-delivery validation or the controlled R4 physical drills. No client deployment or unattended 24-hour acceptance is implied.
