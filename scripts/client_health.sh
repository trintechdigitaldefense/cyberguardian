#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DATA_DIR="${CG_DATA_DIR:-$ROOT/data}"
if [[ "$DATA_DIR" != /* ]]; then DATA_DIR="$ROOT/$DATA_DIR"; fi
ok=0
fail=0
failures=()

check() {
  local url="$1" label="$2"
  local -a headers=()
  if [[ "$url" == *":8080/health" && -n "${CG_PILOT_RUN_ID:-}" ]]; then
    headers=(-H "X-CG-Pilot-Run-ID: $CG_PILOT_RUN_ID" -H "X-Tenant-ID: ${CG_TENANT_ID:-default}")
  fi
  if curl -fsS --max-time 3 "${headers[@]}" "$url" | grep -qi "ok"; then
    echo "  [OK] $label"
    ok=$((ok+1))
  else
    echo "  [FAIL] $label"
    failures+=("$label")
    fail=$((fail+1))
  fi
}

echo "============================================"
echo " CyberGuardian Client Pilot Health Check"
echo "============================================"
if [[ -f "$DATA_DIR/credentials.json" && -r "$DATA_DIR/credentials.json" ]]; then
  echo "  [OK] credentials file present"
  ok=$((ok+1))
else
  echo "  [FAIL] credentials file missing"
  failures+=("credentials file missing")
  fail=$((fail+1))
fi

check http://127.0.0.1:8001/health "Decision service"
check http://127.0.0.1:8080/health "API gateway"
check http://127.0.0.1:8002/health "NAD processor"
check http://127.0.0.1:3000/health "Dashboard"

if [[ -f "$DATA_DIR/cyberguardian.db" && -f "$DATA_DIR/audit_ledger.jsonl" ]]; then
  if PYTHONPATH="$ROOT/control-plane/api" python3 "$ROOT/control-plane/api/outbox_worker.py" \
      --database "$DATA_DIR/cyberguardian.db" \
      --ledger "$DATA_DIR/audit_ledger.jsonl" \
      --heartbeat-file "$DATA_DIR/outbox-worker.heartbeat" \
      --health-stale-seconds 90 --health-once >/dev/null; then
    echo "  [OK] outbox worker heartbeat and queue health"
    ok=$((ok+1))
  else
    echo "  [FAIL] outbox worker heartbeat or queue health"
    failures+=("outbox worker heartbeat or queue health")
    fail=$((fail+1))
  fi
else
  echo "  [FAIL] outbox database or audit ledger missing"
  failures+=("outbox database or audit ledger missing")
  fail=$((fail+1))
fi

if python3 - "$DATA_DIR" <<'PY'
import sqlite3
import sys
from pathlib import Path
from urllib.parse import quote

root = Path(sys.argv[1])
databases = [
    path for path in root.rglob("*")
    if path.is_file() and path.suffix.lower() in {".db", ".sqlite", ".sqlite3"}
]
if not databases:
    raise SystemExit(1)
for path in databases:
    uri = "file:" + quote(str(path.resolve())) + "?mode=ro"
    with sqlite3.connect(uri, uri=True, timeout=5) as conn:
        row = conn.execute("PRAGMA integrity_check").fetchone()
    if not row or row[0] != "ok":
        raise SystemExit(1)
PY
then
  echo "  [OK] SQLite database integrity"
  ok=$((ok+1))
else
  echo "  [FAIL] SQLite database integrity"
  failures+=("SQLite database integrity")
  fail=$((fail+1))
fi

if CG_DATA_DIR="$DATA_DIR" python3 "$ROOT/scripts/verify_audit_ledger.py" >/dev/null 2>&1; then
  echo "  [OK] audit ledger integrity"
  ok=$((ok+1))
else
  echo "  [FAIL] audit ledger integrity"
  failures+=("audit ledger integrity")
  fail=$((fail+1))
fi

if python3 - "$DATA_DIR" <<'PY'
import os
import stat
import sys
from pathlib import Path

data = Path(sys.argv[1])
if not data.is_dir() or data.is_symlink():
    raise SystemExit(1)
if stat.S_IMODE(data.stat().st_mode) & 0o077:
    raise SystemExit(1)
credentials = data / "credentials.json"
if credentials.exists() and stat.S_IMODE(credentials.stat().st_mode) & 0o077:
    raise SystemExit(1)
PY
then
  echo "  [OK] persistent data and credentials permissions"
  ok=$((ok+1))
else
  echo "  [FAIL] persistent data or credentials permissions"
  failures+=("persistent data or credentials permissions")
  fail=$((fail+1))
fi

if [[ -z "${CG_ALERT_WEBHOOK_URL:-}" && "${CG_REQUIRE_ALERT_WEBHOOK:-1}" == "1" ]]; then
  echo "  [FAIL] alert webhook is not configured"
  failures+=("alert webhook is not configured")
  fail=$((fail+1))
fi

status="healthy"
if [[ "$fail" -gt 0 ]]; then
  status="unhealthy"
fi

if [[ -n "${CG_ALERT_WEBHOOK_URL:-}" ]]; then
  alert_args=(--state-file "$DATA_DIR/monitoring-state.json" --status "$status")
  for item in "${failures[@]}"; do
    alert_args+=(--failure "$item")
  done
  if python3 "$ROOT/scripts/alert_webhook.py" "${alert_args[@]}"; then
    echo "  [OK] alert state delivered/deduplicated"
  else
    echo "  [FAIL] alert webhook delivery"
    fail=$((fail+1))
  fi
else
  echo "  [WARN] no remote alert was sent; configure CG_ALERT_WEBHOOK_URL"
fi

echo "============================================"
echo " Passed: $ok  Failed: $fail"
if [[ "$fail" -eq 0 ]]; then
  echo " Health result: PASS"
else
  echo " Health result: FAIL — stop pilot and inspect service logs"
fi
echo "============================================"
[[ "$fail" -eq 0 ]]
