#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
if [[ "${CG_BACKUP_SERVICES_STOPPED:-}" != "YES" ]]; then
  echo "Refusing backup: stop every CyberGuardian API, dashboard, decision, NAD and outbox service first." >&2
  echo "After verifying the services are stopped, set CG_BACKUP_SERVICES_STOPPED=YES." >&2
  exit 2
fi
DATA_DIR="${CG_DATA_DIR:-$ROOT/data}"
if [[ "$DATA_DIR" != /* ]]; then DATA_DIR="$ROOT/$DATA_DIR"; fi
if [[ $# -ne 1 ]]; then
  echo "Usage: CG_BACKUP_SERVICES_STOPPED=YES $0 /path/to/private/off-host-backups" >&2
  exit 2
fi
exec python3 "$ROOT/scripts/backup_data.py" \
  --source "$DATA_DIR" \
  --destination "$1" \
  --services-stopped
