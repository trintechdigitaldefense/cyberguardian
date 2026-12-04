"""Bootstrap and security middleware for the assembled CyberGuardian API gateway."""
from __future__ import annotations

import importlib.util
import hashlib
import hmac
import json
import fcntl
from datetime import datetime, timezone
import audit_ledger as _audit_ledger
import logging
import os
import re
import sqlite3
import subprocess
import time
import sys
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path
from urllib.parse import parse_qsl, urlencode

from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from agent_credentials import active_agent_api_keys, find_agent_by_api_key, get_agent_credential, load_agent_credentials
from command_signing import sign_envelope
from audit_ledger import append_event as _append_audit_ledger_event
from fleet_lifecycle import project_fleet_lifecycle

_ROOT = Path(__file__).resolve().parent
_FULL = _ROOT / "main_full.py"


def _verify_assembled_gateway() -> None:
    checksum_file = _ROOT / "GATEWAY_SHA256.txt"
    try:
        checksum_text = checksum_file.read_text(encoding="ascii")
    except OSError as exc:
        raise RuntimeError("canonical gateway checksum file is unavailable") from exc
    match = re.search(
        r"^([0-9a-fA-F]{64})\\s+main_full\\.py\\s*$",
        checksum_text,
        re.MULTILINE,
    )
    if not match:
        raise RuntimeError("canonical gateway checksum entry is invalid")
    if not _FULL.is_file() or _FULL.stat().st_size < 20_000:
        raise RuntimeError("canonical gateway is missing or has an unexpected size")
    actual = hashlib.sha256(_FULL.read_bytes()).hexdigest()
    if not hmac.compare_digest(actual, match.group(1).lower()):
        raise RuntimeError("canonical gateway SHA-256 verification failed")
    size_match = re.search(r"^#\\s*size\\s+(\\d+)\\s*$", checksum_text, re.MULTILINE)
    if size_match and _FULL.stat().st_size != int(size_match.group(1)):
        raise RuntimeError("canonical gateway size verification failed")


def _ensure() -> Path:
    production = os.getenv("CG_PRODUCTION", "0").strip().lower() in {"1", "true", "yes", "on"}
    if _FULL.is_file():
        try:
            _verify_assembled_gateway()
            return _FULL
        except (OSError, RuntimeError):
            if production:
                raise
    elif production:
        raise RuntimeError("canonical gateway must be assembled during the image build, not at production startup")

    assembler = _ROOT / "assemble_main.py"
    result = subprocess.run(
        [sys.executable, str(assembler)],
        cwd=str(_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(result.stderr or result.stdout or "gateway assembly failed")
    _verify_assembled_gateway()
    return _FULL


_target = _ensure()
_spec = importlib.util.spec_from_file_location("cg_api_main", _target)
if _spec is None or _spec.loader is None:
    raise RuntimeError("cannot load assembled gateway")
_mod = importlib.util.module_from_spec(_spec)
sys.modules["cg_api_main"] = _mod
_spec.loader.exec_module(_mod)
import issue_memory as _issue_memory

app = _mod.app


def _parse_audit_window(value: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (TypeError, ValueError) as exc:
        raise ValueError("report window timestamps must be ISO-8601") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("report window timestamps must include an explicit timezone")
    return parsed.astimezone(timezone.utc)


def _historical_audit_tenant(envelope: dict, tenant_id: str) -> str | None:
    """Return only the tenant bound to the hash-chained event envelope.

    Audit detail, asset ownership and pending-action state are mutable or
    caller-controlled context. They must never be used to reconstruct the
    tenant boundary for historical records. Legacy events without an
    envelope-level tenant_id are intentionally excluded from client reports.
    """
    if not isinstance(envelope, dict):
        return None
    event_tenant = envelope.get("tenant_id")
    if not isinstance(event_tenant, str) or not event_tenant:
        return None
    return event_tenant if event_tenant == tenant_id else None


@app.get("/v1/audit/history")
async def historical_audit(
    request: Request,
    start: str,
    end: str,
    tenant_id: str = "",
    limit: int = 500,
    offset: int = 0,
    snapshot_head: str = "",
):
    """Read a verified, tenant-scoped, stable page of historical audit events."""
    tenant_id = str(tenant_id or getattr(request.state, "tenant_id", "") or "").strip()
    if not tenant_id:
        return JSONResponse({"detail": "verified tenant context is required"}, status_code=403)
    try:
        start_at = _parse_audit_window(start)
        end_at = _parse_audit_window(end)
    except ValueError as exc:
        return JSONResponse({"detail": str(exc)}, status_code=422)
    if end_at <= start_at:
        return JSONResponse({"detail": "report end must be later than report start"}, status_code=422)
    if (end_at - start_at).total_seconds() > 3660 * 86400:
        return JSONResponse({"detail": "historical report window exceeds the 10-year maximum"}, status_code=422)
    if not 1 <= limit <= 500 or not 0 <= offset <= 50000:
        return JSONResponse({"detail": "invalid historical audit pagination"}, status_code=422)

    ledger_path = Path(_AUDIT_LEDGER_PATH)
    matching_items = []
    matching_count = 0
    requested_head = str(snapshot_head or "")
    found_head = requested_head == _audit_ledger.GENESIS

    def collect_verified_record(record):
        nonlocal matching_count, found_head
        if found_head:
            return
        envelope = record.get("event")
        fields = envelope.get("fields") if isinstance(envelope, dict) else None
        if isinstance(fields, dict):
            recorded_at = float(record["recorded_at"])
            event_at = datetime.fromtimestamp(recorded_at, timezone.utc)
            if start_at <= event_at < end_at:
                scoped_tenant = _historical_audit_tenant(envelope, tenant_id)
                if scoped_tenant == tenant_id:
                    matching_count += 1
                    if offset <= matching_count - 1 < offset + limit:
                        matching_items.append({
                            "source_record_id": str(record.get("event_id") or ""),
                            "timestamp": event_at.isoformat().replace("+00:00", "Z"),
                            "event": str(fields.get("event") or "recorded_activity"),
                            "action": str(fields.get("action") or ""),
                            "actor": str(fields.get("actor") or ""),
                            "target": str(fields.get("target") or ""),
                            "detail": str(fields.get("detail") or ""),
                            "asset_id": str(fields.get("asset_id") or ""),
                            "tenant_id": scoped_tenant,
                            "record_hash": str(record.get("hash") or ""),
                        })
        if requested_head and record.get("hash") == requested_head:
            found_head = True

    try:
        ledger_path.parent.mkdir(parents=True, exist_ok=True)
        lock_fd = _audit_ledger._open_lock(
            ledger_path.with_name(ledger_path.name + ".lock"), fcntl.LOCK_SH
        )
        try:
            # Verify and collect report rows in one locked traversal. Callback
            # output is used only if the verifier validates the entire chain.
            integrity = _audit_ledger._verify_ledger_unlocked(
                ledger_path, on_record=collect_verified_record
            )
            if not integrity.get("valid"):
                return JSONResponse({"detail": "audit history integrity verification failed"}, status_code=503)
            pinned_head = requested_head or str(integrity.get("head") or _audit_ledger.GENESIS)
            if not requested_head:
                found_head = True
            if not found_head:
                return JSONResponse({"detail": "historical audit snapshot is no longer available"}, status_code=409)
        finally:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
            os.close(lock_fd)
    except (OSError, ValueError, TypeError, KeyError, OverflowError, json.JSONDecodeError):
        _logger.exception("historical audit read failed")
        return JSONResponse({"detail": "historical audit source is unavailable or invalid"}, status_code=503)

    return {
        "tenant_id": tenant_id,
        "start": start_at.isoformat().replace("+00:00", "Z"),
        "end": end_at.isoformat().replace("+00:00", "Z"),
        "boundary": "[start, end)",
        "timezone": "UTC",
        "snapshot_head": pinned_head,
        "total": matching_count,
        "offset": offset,
        "limit": limit,
        "has_more": offset + limit < matching_count,
        "items": matching_items,
    }



@app.on_event("startup")
async def _migrate_legacy_issue_tenant_associations():
    def lookup_asset_tenant(asset_id: str):
        with _mod.db() as conn:
            row = conn.execute(
                "SELECT tenant_id FROM assets WHERE asset_id=?",
                (asset_id,),
            ).fetchone()
        return row["tenant_id"] if row else None

    result = _issue_memory.migrate_legacy_tenant_ids(lookup_asset_tenant)
    if result["unresolved"]:
        print(
            "[security] issue-memory legacy records without a resolvable tenant "
            f"remain hidden from tenant-scoped views: {len(result['unresolved'])}"
        )


@app.on_event("startup")
async def _validate_workload_credentials():
    if not _mod._agent_id.production_mode():
        return
    names = (
        "CYBERGUARDIAN_API_KEY",
        "CG_DASHBOARD_API_KEY",
        "CG_NAD_API_KEY",
        "CG_OPERATOR_ASSERTION_SECRET",
        "DECISION_SERVICE_API_KEY",
    )
    values = [os.environ.get(name, "").strip() for name in names]
    configured_admin = _mod.admin_key()
    if not configured_admin or not hmac.compare_digest(configured_admin, values[0]):
        raise RuntimeError("configured administrator API key must match the controller credential store")
    values[0] = configured_admin
    if any(len(value.encode("utf-8")) < 32 for value in values):
        raise RuntimeError("all production service credentials and signing secrets must be at least 32 bytes")
    if len(set(values)) != len(values):
        raise RuntimeError("administrator, workload, decision-service and operator secrets must all be unique")

    credentials_path = Path(getattr(_mod, "CREDS_PATH", Path("data") / "credentials.json"))
    try:
        stored_credentials = json.loads(credentials_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError) as exc:
        raise RuntimeError("production audit checkpoint credentials are unavailable") from exc
    if not isinstance(stored_credentials, dict):
        raise RuntimeError("production credentials file has an invalid schema")
    audit_key_hex = str(
        os.environ.get("CG_AUDIT_CHECKPOINT_KEY_HEX")
        or stored_credentials.get("audit_checkpoint_key_hex")
        or ""
    ).strip()
    try:
        audit_key = bytes.fromhex(audit_key_hex)
    except ValueError as exc:
        raise RuntimeError("production audit checkpoint key must be hexadecimal") from exc
    if len(audit_key) < 32:
        raise RuntimeError("production audit checkpoint key must contain at least 32 random bytes")
    if audit_key in {value.encode("utf-8") for value in values}:
        raise RuntimeError("production audit checkpoint key must be distinct from workload credentials")

# Dashboard operator assertions are verified at the gateway boundary. Agent
# credentials are handled by the existing asset-scoped middleware below.
import operator_context as _operator_context
from service_auth import dashboard_scope_allows, nad_scope_allows
_logger = logging.getLogger("cyberguardian.operator_audit")
_original_write_audit = _mod.write_audit
_original_is_admin = _mod.is_admin
_AUDIT_LEDGER_PATH = Path(
    os.environ.get("CG_AUDIT_LEDGER_PATH")
    or (Path(os.environ.get("CG_DATA_DIR", str(_ROOT.parents[1] / "data"))) / "audit_ledger.jsonl")
)


def _is_admin_with_operator(key: str):
    claims = _operator_context.CURRENT_OPERATOR.get()
    dashboard_key = os.environ.get("CG_DASHBOARD_API_KEY", "")
    if (
        claims
        and dashboard_key
        and key
        and hmac.compare_digest(key, dashboard_key)
        and claims.get("role") in {"admin", "operator"}
    ):
        return True
    return _original_is_admin(key)


_mod.is_admin = _is_admin_with_operator


def _write_audit_with_operator(*args, **kwargs):
    claims = _operator_context.CURRENT_OPERATOR.get()
    if claims:
        kwargs["actor"] = claims["sub"]
        detail = str(kwargs.get("detail") or "")
        context = json.dumps({
            "actor_role": claims["role"],
            "tenant_id": claims["tenant_id"],
            "request_id": claims["request_id"],
        }, sort_keys=True, separators=(",", ":"))
        kwargs["detail"] = (detail + " | " + context).strip(" |")
    # Commit the independent append-only evidence first. If its chain is
    # corrupt or storage is unavailable, do not report an audit write as
    # successful; the original SQLite audit remains a queryable index.
    ledger_event = {"args": list(args), "fields": kwargs}
    if claims:
        # Bind tenant identity outside caller-controlled fields and detail.
        # The envelope is covered by the append-only ledger hash chain.
        ledger_event["tenant_id"] = str(claims["tenant_id"])
    _append_audit_ledger_event(_AUDIT_LEDGER_PATH, ledger_event)
    return _original_write_audit(*args, **kwargs)


_mod.write_audit = _write_audit_with_operator


def _asset_matches_tenant(asset_id: str, tenant_id: str) -> bool:
    if not asset_id:
        return False
    try:
        with _mod.db() as conn:
            row = conn.execute(
                "SELECT tenant_id FROM assets WHERE asset_id = ?",
                (asset_id,),
            ).fetchone()
    except Exception:
        _logger.exception("asset tenant lookup failed")
        return False
    return bool(row) and str(row["tenant_id"] or "default") == tenant_id


def _pending_action_matches_tenant(action_id: str, tenant_id: str) -> bool:
    if not action_id:
        return False
    try:
        with _mod.db() as conn:
            columns = {row[1] for row in conn.execute("PRAGMA table_info(pending_actions)")}
            if "id" not in columns:
                return False
            if "asset_id" in columns:
                row = conn.execute(
                    "SELECT asset_id" + (", tenant_id" if "tenant_id" in columns else "")
                    + " FROM pending_actions WHERE id = ?",
                    (action_id,),
                ).fetchone()
                if not row:
                    return False
                if "tenant_id" in columns and str(row["tenant_id"] or "default") != tenant_id:
                    return False
                return _asset_matches_tenant(str(row["asset_id"] or ""), tenant_id)
            if "tenant_id" in columns:
                row = conn.execute(
                    "SELECT tenant_id FROM pending_actions WHERE id = ?", (action_id,)
                ).fetchone()
                return bool(row) and str(row["tenant_id"] or "default") == tenant_id
            # Older pending_actions schemas do not carry asset_id or
            # tenant_id. For those rows, resolve the owning tenant from the
            # action target or an explicit asset_id embedded in parameters.
            fallback_columns = [
                name for name in ("target", "parameters") if name in columns
            ]
            if not fallback_columns:
                return False
            row = conn.execute(
                "SELECT " + ", ".join(fallback_columns)
                + " FROM pending_actions WHERE id = ?",
                (action_id,),
            ).fetchone()
            if not row:
                return False
            asset_candidates = []
            if "target" in fallback_columns:
                target = str(row["target"] or "").strip()
                if target:
                    asset_candidates.append(target)
            if "parameters" in fallback_columns:
                try:
                    parameters = json.loads(row["parameters"] or "{}")
                except (ValueError, TypeError):
                    parameters = {}
                if isinstance(parameters, dict):
                    for key in ("asset_id", "asset", "host_id"):
                        value = str(parameters.get(key) or "").strip()
                        if value:
                            asset_candidates.append(value)
            return any(
                _asset_matches_tenant(asset_id, tenant_id)
                for asset_id in dict.fromkeys(asset_candidates)
            )
    except Exception:
        _logger.exception("pending action tenant lookup failed")
    return False


def _deny_verified_operator(request: Request, claims: dict, reason: str, status_code: int = 403):
    context_token = _operator_context.CURRENT_OPERATOR.set(claims)
    try:
        _mod.write_audit(
            event="operator_request_denied",
            action=request.method,
            target=request.url.path,
            actor=claims["sub"],
            detail=reason,
            result_ok=0,
        )
    except Exception:
        _logger.exception("operator denial audit write failed")
    finally:
        _operator_context.CURRENT_OPERATOR.reset(context_token)
    return JSONResponse({"detail": reason}, status_code=status_code)


def _item_matches_tenant(item: dict, tenant_id: str) -> bool:
    item_tenant = item.get("tenant_id")
    if item_tenant is not None:
        return str(item_tenant or "default") == tenant_id
    detail = str(item.get("detail") or "")
    marker = detail.rfind("{")
    if marker >= 0:
        try:
            detail_context = json.loads(detail[marker:])
            if detail_context.get("tenant_id") is not None:
                return str(detail_context["tenant_id"]) == tenant_id
        except (ValueError, TypeError):
            pass
    asset_id = str(item.get("asset_id") or "")
    if asset_id:
        return _asset_matches_tenant(asset_id, tenant_id)
    pending_id = str(item.get("pending_action_id") or item.get("id") or "")
    if pending_id:
        return _pending_action_matches_tenant(pending_id, tenant_id)
    return False


async def _filter_dashboard_tenant_response(response, tenant_id: str, path: str):
    list_key = {
        "/v1/fleet": "items",
        "/v1/gate": "pending",
        "/v1/audit": "items",
        "/v1/audit/history": "items",
        "/v1/feedback": "items",
        "/v1/issues/client-view": "items",
    }.get(path)
    if not list_key or response.status_code >= 400:
        return response
    content_type = str(response.headers.get("content-type") or "")
    if "application/json" not in content_type:
        return response
    chunks = []
    async for chunk in response.body_iterator:
        chunks.append(chunk)
    try:
        payload = json.loads(b"".join(chunks).decode("utf-8"))
    except (UnicodeError, ValueError):
        return JSONResponse({"detail": "tenant response could not be validated"}, status_code=502)
    if not isinstance(payload, dict) or not isinstance(payload.get(list_key), list):
        return JSONResponse({"detail": "tenant response shape could not be validated"}, status_code=502)
    filtered = [item for item in payload[list_key] if isinstance(item, dict) and _item_matches_tenant(item, tenant_id)]
    if path == "/v1/fleet":
        # Enrollment revocation is authoritative even if the last heartbeat
        # left the inventory row marked online.
        enrolled_credentials = load_agent_credentials()
        for item in filtered:
            credential = enrolled_credentials.get(str(item.get("asset_id") or ""))
            if credential and str(credential.get("status") or "").lower() in {"revoked", "disabled"}:
                item["status"] = str(credential["status"]).lower()
        try:
            stale_after = int(os.environ.get("CG_AGENT_STALE_AFTER_SECONDS", "180"))
        except ValueError:
            stale_after = 180
        filtered = project_fleet_lifecycle(
            filtered,
            now=time.time(),
            stale_after_seconds=stale_after,
        )
    payload[list_key] = filtered
    if path == "/v1/gate":
        payload["pending_count"] = len(filtered)
    elif path == "/v1/fleet":
        payload["total"] = len(filtered)
        payload["online"] = sum(1 for item in filtered if item.get("status") == "online")
        payload["offline"] = sum(1 for item in filtered if item.get("status") != "online")
    elif "count" in payload:
        payload["count"] = len(filtered)
    headers = {
        key: value for key, value in response.headers.items()
        if key.lower() not in {"content-length", "content-type", "transfer-encoding"}
    }
    return JSONResponse(
        payload,
        status_code=response.status_code,
        headers=headers,
        background=getattr(response, "background", None),
    )


# Request-scoped database transaction used by agent event idempotency.
# The route handlers continue to call _mod.db(); during an idempotent delivery
# they reuse this connection so the business write and replay record commit
# atomically in the same SQLite transaction.
_IDEMPOTENCY_DB = ContextVar("cg_idempotency_db", default=None)
_ORIGINAL_DB = _mod.db


@contextmanager
def _request_scoped_db():
    connection = _IDEMPOTENCY_DB.get()
    if connection is not None:
        yield connection
        return
    with _ORIGINAL_DB() as connection:
        yield connection


_mod.db = _request_scoped_db
_AGENT_IDEMPOTENCY_PATHS = {"/v1/detections", "/v1/agent/command-result"}
_AGENT_EVENT_ID_RE = re.compile(r"^[0-9a-f]{64}$")
_AGENT_IDEMPOTENCY_MAX_RECORDS = 200000


@app.middleware("http")
async def _issue_memory_tenant_scope(request: Request, call_next):
    tenant_id = (
        getattr(request.state, "tenant_id", None)
        or request.headers.get("X-Tenant-ID")
    )
    token = _issue_memory.set_current_tenant(tenant_id)
    try:
        return await call_next(request)
    finally:
        _issue_memory.reset_current_tenant(token)


@app.middleware("http")
async def _agent_event_idempotency(request: Request, call_next):
    if request.method.upper() != "POST" or request.url.path not in _AGENT_IDEMPOTENCY_PATHS:
        return await call_next(request)

    event_id = (request.headers.get("X-CG-Event-ID") or "").strip().lower()
    if not event_id:
        return await call_next(request)
    if not _AGENT_EVENT_ID_RE.fullmatch(event_id):
        return JSONResponse({"detail": "invalid agent event id"}, status_code=400)

    raw_body = await request.body()
    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except (UnicodeError, ValueError):
        return JSONResponse({"detail": "invalid idempotent event body"}, status_code=400)
    if not isinstance(payload, dict):
        return JSONResponse({"detail": "idempotent event body must be an object"}, status_code=400)

    asset_id = str(payload.get("asset_id") or "").strip()
    tenant_id = str(request.headers.get("X-Tenant-ID") or payload.get("tenant_id") or "").strip()
    if not asset_id or not tenant_id:
        return JSONResponse({"detail": "asset and tenant are required for idempotent delivery"}, status_code=400)

    canonical = json.dumps(
        {"kind": request.method.upper(), "path": request.url.path, "payload": payload},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    expected_event_id = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    if not hmac.compare_digest(event_id, expected_event_id):
        return JSONResponse({"detail": "agent event id does not match request payload"}, status_code=400)

    db_path = Path(_mod.DB_PATH)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(str(db_path), timeout=30)
    connection.row_factory = sqlite3.Row
    try:
        connection.execute("PRAGMA busy_timeout=30000")
        connection.execute("PRAGMA synchronous=FULL")
        connection.execute("BEGIN IMMEDIATE")
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS cg_agent_idempotency (
                tenant_id TEXT NOT NULL,
                asset_id TEXT NOT NULL,
                event_id TEXT NOT NULL,
                method TEXT NOT NULL,
                path TEXT NOT NULL,
                status_code INTEGER NOT NULL,
                content_type TEXT NOT NULL,
                response_body BLOB NOT NULL,
                created_at REAL NOT NULL,
                PRIMARY KEY (tenant_id, asset_id, event_id, method, path)
            )
            """
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_cg_agent_idempotency_created_at "
            "ON cg_agent_idempotency(created_at)"
        )
        existing = connection.execute(
            """
            SELECT status_code, content_type, response_body
            FROM cg_agent_idempotency
            WHERE tenant_id=? AND asset_id=? AND event_id=? AND method=? AND path=?
            """,
            (tenant_id, asset_id, event_id, request.method.upper(), request.url.path),
        ).fetchone()
        if existing:
            connection.commit()
            return Response(
                content=bytes(existing["response_body"]),
                status_code=int(existing["status_code"]),
                media_type=str(existing["content_type"] or "application/json"),
                headers={"X-CG-Idempotent-Replay": "true"},
            )

        now = time.time()
        # Keep replay records for the full lifetime of offline queue entries.
        # The queue has no automatic expiry, so this table is bounded by a
        # fail-closed capacity limit rather than deleting old idempotency keys.
        count = connection.execute("SELECT COUNT(*) FROM cg_agent_idempotency").fetchone()[0]
        if int(count) >= _AGENT_IDEMPOTENCY_MAX_RECORDS:
            connection.rollback()
            return JSONResponse({"detail": "agent idempotency capacity reached"}, status_code=503)

        token = _IDEMPOTENCY_DB.set(connection)
        try:
            sent = False

            async def replay_body():
                nonlocal sent
                if not sent:
                    sent = True
                    return {"type": "http.request", "body": raw_body, "more_body": False}
                return {"type": "http.disconnect"}

            replay_request = Request(request.scope, replay_body)
            response = await call_next(replay_request)
            chunks = []
            async for chunk in response.body_iterator:
                chunks.append(chunk)
            response_body = b"".join(chunks)
            status_code = int(response.status_code)
            retryable_status = status_code in {408, 425, 429} or status_code >= 500
            if (200 <= status_code < 300) or (400 <= status_code < 500 and not retryable_status):
                connection.execute(
                    """
                    INSERT INTO cg_agent_idempotency
                    (tenant_id, asset_id, event_id, method, path, status_code, content_type, response_body, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        tenant_id,
                        asset_id,
                        event_id,
                        request.method.upper(),
                        request.url.path,
                        status_code,
                        response.headers.get("content-type", "application/json"),
                        response_body,
                        now,
                    ),
                )
                connection.commit()
            else:
                connection.rollback()

            headers = {
                key: value
                for key, value in response.headers.items()
                if key.lower() not in {"content-length", "transfer-encoding"}
            }
            return Response(
                content=response_body,
                status_code=status_code,
                headers=headers,
                background=response.background,
            )
        except BaseException:
            connection.rollback()
            raise
        finally:
            _IDEMPOTENCY_DB.reset(token)
    except BaseException:
        connection.rollback()
        raise
    finally:
        connection.close()


@app.middleware("http")
async def _verify_dashboard_operator(request: Request, call_next):
    api_key = str(request.headers.get("X-API-Key") or "")
    dashboard_key = str(os.environ.get("CG_DASHBOARD_API_KEY") or "")
    nad_key = str(os.environ.get("CG_NAD_API_KEY") or "")
    is_agent = bool(api_key and find_agent_by_api_key(api_key))
    if not is_agent and nad_key and hmac.compare_digest(api_key, nad_key):
        if not nad_scope_allows(request.method, request.url.path):
            return JSONResponse({"detail": "NAD service is not authorized for this endpoint"}, status_code=403)
        body = await request.body()
        try:
            payload = json.loads(body.decode("utf-8"))
        except (UnicodeError, ValueError):
            return JSONResponse({"detail": "NAD detection payload is invalid"}, status_code=400)
        asset_id = str(payload.get("asset_id") or "").strip() if isinstance(payload, dict) else ""
        if not asset_id:
            return JSONResponse({"detail": "NAD detections require a registered asset_id"}, status_code=400)
        with _mod.db() as conn:
            asset = conn.execute(
                "SELECT tenant_id FROM assets WHERE asset_id=?",
                (asset_id,),
            ).fetchone()
        registered_tenant = str(asset["tenant_id"] or "").strip() if asset else ""
        if not registered_tenant:
            return JSONResponse({"detail": "NAD asset is not registered to a tenant"}, status_code=403)
        requested_tenant = str(request.headers.get("X-Tenant-ID") or "").strip()
        if requested_tenant and requested_tenant != registered_tenant:
            return JSONResponse({"detail": "NAD tenant does not match registered asset"}, status_code=403)
        headers = [
            (key, value)
            for key, value in request.scope.get("headers", [])
            if key.lower() != b"x-tenant-id"
        ]
        headers.append((b"x-tenant-id", registered_tenant.encode("utf-8")))
        request.scope["headers"] = headers
        sent = False

        async def replay_nad_body():
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": body, "more_body": False}
            return {"type": "http.disconnect"}

        request = Request(request.scope, replay_nad_body)
        request.state.tenant_id = registered_tenant
        return await call_next(request)
    if not is_agent and dashboard_key and hmac.compare_digest(api_key, dashboard_key) and request.url.path != "/health":
        if not dashboard_scope_allows(request.method, request.url.path):
            return JSONResponse({"detail": "dashboard service is not authorized for this endpoint"}, status_code=403)
        if not _mod._agent_id.production_mode():
            request.state.tenant_id = str(request.headers.get("X-Tenant-ID") or "default")
            return await call_next(request)
        secret = os.environ.get("CG_OPERATOR_ASSERTION_SECRET", "")
        if len(secret.encode("utf-8")) < 32:
            return JSONResponse({"detail": "operator assertion verification is not configured"}, status_code=503)
        assertion = request.headers.get("X-CG-Operator-Assertion", "")
        tenant_id = str(request.headers.get("X-Tenant-ID") or "")
        if not assertion or not tenant_id:
            return JSONResponse({"detail": "verified operator context required"}, status_code=401)
        try:
            claims = _operator_context.verify_assertion(
                assertion,
                secret=secret,
                method=request.method,
                path=request.url.path,
                tenant_id=tenant_id,
                replay_db=Path(os.environ.get("CG_DATA_DIR", "/app/data")) / "operator_assertion_nonces.sqlite3",
            )
        except _operator_context.AssertionError as exc:
            return JSONResponse({"detail": str(exc)}, status_code=403)
        requested_tenants = request.query_params.getlist("tenant_id")
        if any(value != claims["tenant_id"] for value in requested_tenants):
            return _deny_verified_operator(request, claims, "operator tenant does not match requested tenant")
        raw_body = await request.body()
        if raw_body:
            try:
                body_claims = json.loads(raw_body.decode("utf-8"))
            except (UnicodeError, ValueError):
                return _deny_verified_operator(request, claims, "invalid JSON request body", 400)
            if isinstance(body_claims, dict):
                body_tenant = body_claims.get("tenant_id")
                if body_tenant and str(body_tenant) != claims["tenant_id"]:
                    return _deny_verified_operator(request, claims, "operator tenant does not match request body tenant")
                if request.url.path == "/v1/feedback/benign":
                    asset_id = str(body_claims.get("asset_id") or "")
                    pending_id = str(body_claims.get("pending_action_id") or "")
                    if asset_id and not _asset_matches_tenant(asset_id, claims["tenant_id"]):
                        return _deny_verified_operator(request, claims, "asset is outside the operator tenant")
                    if pending_id and not _pending_action_matches_tenant(pending_id, claims["tenant_id"]):
                        return _deny_verified_operator(request, claims, "pending action is outside the operator tenant")

        rollback_match = re.fullmatch(r"/v1/rollback/([A-Za-z0-9_.:-]{1,128})", request.url.path)
        if rollback_match and not _asset_matches_tenant(rollback_match.group(1), claims["tenant_id"]):
            return _deny_verified_operator(request, claims, "asset is outside the operator tenant")
        pending_match = re.fullmatch(
            r"/v1/gate/(?:approve|reject)/([A-Za-z0-9_.:-]{1,128})",
            request.url.path,
        )
        if pending_match and not _pending_action_matches_tenant(pending_match.group(1), claims["tenant_id"]):
            return _deny_verified_operator(request, claims, "pending action is outside the operator tenant")

        async def replay_operator_body():
            nonlocal raw_body
            payload = raw_body
            raw_body = b""
            return {"type": "http.request", "body": payload, "more_body": False}

        # Pass the authenticated tenant into gateway handlers that expose a
        # tenant_id query filter. Routes without that parameter ignore it.
        query_pairs = parse_qsl(
            request.scope.get("query_string", b"").decode("latin-1"),
            keep_blank_values=True,
        )
        if not any(key == "tenant_id" for key, _ in query_pairs):
            query_pairs.append(("tenant_id", claims["tenant_id"]))
        request.scope["query_string"] = urlencode(query_pairs).encode("ascii")
        request = Request(request.scope, replay_operator_body)
        request.state.operator_context = claims
        request.state.tenant_id = claims["tenant_id"]
        context_token = _operator_context.CURRENT_OPERATOR.set(claims)
        try:
            # Persist an authorization record before a state-changing handler
            # can run. If the audit store is unavailable, fail closed.
            try:
                _mod.write_audit(
                    event="operator_request_started",
                    action=request.method,
                    target=request.url.path,
                    actor=claims["sub"],
                    detail="operator request authorized",
                    result_ok=1,
                )
            except Exception:
                _logger.exception("operator audit start write failed")
                return JSONResponse({"detail": "operator audit store unavailable"}, status_code=503)
            response = await call_next(request)
            response = await _filter_dashboard_tenant_response(
                response, claims["tenant_id"], request.url.path,
            )
            try:
                _mod.write_audit(
                    event="operator_request_completed",
                    action=request.method,
                    target=request.url.path,
                    actor=claims["sub"],
                    detail=f"HTTP {response.status_code}",
                    result_ok=1 if response.status_code < 400 else 0,
                )
            except Exception:
                # The start record remains durable and explicitly shows that
                # the request entered the handler; operators must investigate.
                _logger.exception("operator audit completion write failed")
            return response
        finally:
            _operator_context.CURRENT_OPERATOR.reset(context_token)
    return await call_next(request)

# Extend the gateway's accepted API-key set with active per-agent keys. Admin
# authorization remains separate because _mod.is_admin() only accepts admin_key().
_original_valid_keys = _mod.valid_keys


def _valid_keys() -> set[str]:
    service_keys = {
        value for value in (
            os.environ.get("CG_DASHBOARD_API_KEY", "").strip(),
            os.environ.get("CG_NAD_API_KEY", "").strip(),
        ) if value
    }
    return set(_original_valid_keys()) | service_keys | active_agent_api_keys()


_mod.valid_keys = _valid_keys


@app.middleware("http")
async def _agent_scope_and_command_signing(request: Request, call_next):
    path = request.url.path
    agent_paths = {
        "/v1/assets/register",
        "/v1/agent/commands",
        "/v1/agent/command-result",
        "/v1/detections",
    }
    api_key = str(request.headers.get("X-API-Key") or "")
    agent_match = find_agent_by_api_key(api_key) if api_key else None
    nad_key = str(os.environ.get("CG_NAD_API_KEY") or "")
    if nad_key and hmac.compare_digest(api_key, nad_key) and nad_scope_allows(request.method, path):
        return await call_next(request)

    # Agent credentials are deliberately limited to the agent's own endpoints.
    # They must never become general-purpose API keys for fleet/admin reads.
    if agent_match and path not in agent_paths:
        return JSONResponse({"detail": "agent key is not authorized for this endpoint"}, status_code=403)
    if path not in agent_paths:
        return await call_next(request)

    body = await request.body()

    async def replay_body():
        nonlocal body
        payload = body
        body = b""
        return {"type": "http.request", "body": payload, "more_body": False}

    request = Request(request.scope, replay_body)
    body_data = {}
    if request.method in ("POST", "PUT") and body:
        try:
            body_data = json.loads(body.decode("utf-8"))
        except (UnicodeError, ValueError):
            return JSONResponse({"detail": "invalid agent request body"}, status_code=400)

    asset_id = str(
        request.query_params.get("asset_id")
        or (body_data.get("asset_id") if isinstance(body_data, dict) else "")
        or ""
    )
    tenant_id = str(
        request.headers.get("X-Tenant-ID")
        or (body_data.get("tenant_id") if isinstance(body_data, dict) else "")
        or "default"
    )
    strict = bool(_mod._agent_id.production_mode())
    record = get_agent_credential(asset_id) if asset_id else None

    if agent_match:
        bound_asset, bound_record = agent_match
        if asset_id != bound_asset:
            return JSONResponse({"detail": "agent key is not bound to the requested asset"}, status_code=403)
        if tenant_id != str(bound_record.get("tenant_id") or "default"):
            return JSONResponse({"detail": "agent tenant does not match enrolled tenant"}, status_code=403)
        record = bound_record
    elif record:
        enrolled_key = str(record.get("api_key") or "")
        if not api_key or not enrolled_key or not hmac.compare_digest(api_key, enrolled_key):
            return JSONResponse({"detail": "agent key does not match asset"}, status_code=403)
        if tenant_id != str(record.get("tenant_id") or "default"):
            return JSONResponse({"detail": "agent tenant does not match enrolled tenant"}, status_code=403)
    elif strict:
        return JSONResponse({"detail": "active per-agent enrollment required"}, status_code=403)
    else:
        ok, reason = _mod._agent_id.assert_not_admin_key_on_agent(api_key)
        if not ok:
            return JSONResponse({"detail": f"agent authentication rejected: {reason}"}, status_code=403)

    request.state.tenant_id = tenant_id
    response = await call_next(request)

    if path != "/v1/agent/commands" or response.status_code != 200:
        return response

    secret = str((record or {}).get("command_secret") or os.environ.get("CG_COMMAND_SIGNING_SECRET") or "")
    if not secret:
        if strict:
            return JSONResponse({"detail": "command signing is not configured"}, status_code=503)
        return response

    chunks = []
    async for chunk in response.body_iterator:
        chunks.append(chunk)
    try:
        result = json.loads(b"".join(chunks).decode("utf-8"))
        commands = result.get("commands") or []
        signed = []
        for command in commands:
            if str(command.get("asset_id") or "") != asset_id:
                return JSONResponse({"detail": "queued command asset mismatch"}, status_code=403)
            signed.append(sign_envelope(command, tenant_id=tenant_id, secret=secret))
        result["commands"] = signed
    except (UnicodeError, ValueError, TypeError) as exc:
        return JSONResponse({"detail": f"command signing failed: {exc}"}, status_code=500)

    return JSONResponse(result, status_code=response.status_code)

# R4 owner-pilot audit evidence. These events are appended to the independent,
# fsync-backed hash-chain ledger; the scorecard requires all four events from
# the same pilot run before it can report audit readiness.
_PILOT_AUDIT_EVENTS = {
    ("GET", "/health"): "pilot_health_check",
    ("POST", "/v1/client-mode"): "pilot_client_mode_on",
    ("POST", "/v1/issues/remember"): "pilot_issue_created",
}
_PILOT_REQUIRED_AUDIT_EVENTS = {
    "pilot_health_check",
    "pilot_client_mode_on",
    "pilot_issue_created",
    "pilot_remediation_blocked",
}


def _pilot_audit_readiness(run_id: str) -> dict:
    run_id = str(run_id or "").strip()
    if not re.fullmatch(r"[0-9a-fA-F-]{36}", run_id):
        return {"ok": False, "records": 0, "events": [], "detail": "pilot run ID is missing or invalid"}
    ledger_path = Path(_AUDIT_LEDGER_PATH)
    lock_fd = None
    try:
        ledger_path.parent.mkdir(parents=True, exist_ok=True)
        lock_fd = _audit_ledger._open_lock(
            ledger_path.with_name(ledger_path.name + ".lock"), fcntl.LOCK_SH
        )
        integrity = _audit_ledger._verify_ledger_unlocked(ledger_path)
        if not integrity.get("valid"):
            return {
                "ok": False, "records": int(integrity.get("records") or 0),
                "events": [], "detail": "audit ledger integrity verification failed",
            }
        if int(integrity.get("records") or 0) <= 0 or not ledger_path.is_file():
            return {"ok": False, "records": 0, "events": [], "detail": "audit ledger is empty"}
        observed = set()
        with ledger_path.open("r", encoding="utf-8") as handle:
            for line in handle:
                record = json.loads(line)
                envelope = record.get("event")
                fields = envelope.get("fields") if isinstance(envelope, dict) else None
                if not isinstance(fields, dict):
                    continue
                detail = str(fields.get("detail") or "")
                if run_id in detail:
                    event_name = str(fields.get("event") or "")
                    if event_name in _PILOT_REQUIRED_AUDIT_EVENTS:
                        observed.add(event_name)
        missing = sorted(_PILOT_REQUIRED_AUDIT_EVENTS - observed)
        return {
            "ok": not missing,
            "records": int(integrity["records"]),
            "events": sorted(observed),
            "detail": (
                f"{len(observed)}/4 required pilot events verified; "
                f"{integrity['records']} hash-chain records"
                if not missing else
                f"missing required pilot audit events: {', '.join(missing)}"
            ),
        }
    except Exception:
        _logger.exception("pilot audit readiness check failed")
        return {"ok": False, "records": 0, "events": [], "detail": "audit ledger is unreadable or unavailable"}
    finally:
        if lock_fd is not None:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
            os.close(lock_fd)


def _response_with_preserved_headers(original: Response, content: bytes, *, body_changed: bool = False) -> Response:
    """Rebuild a consumed response without discarding end-to-end metadata.

    Preserve repeated headers (notably Set-Cookie), content type, CORS/cache
    controls and the original background task. Recompute Content-Length because
    the body may have changed; discard validators/range metadata only when it
    has changed. Hop-by-hop transport headers are never forwarded.
    """
    hop_by_hop = {
        b"content-length", b"transfer-encoding", b"connection", b"keep-alive",
        b"proxy-authenticate", b"proxy-authorization", b"te", b"trailer", b"upgrade",
    }
    changed_body_headers = {b"etag", b"content-md5", b"digest", b"content-range", b"last-modified"}
    copied_headers = [
        (key, value)
        for key, value in original.raw_headers
        if key.lower() not in hop_by_hop
        and not (body_changed and key.lower() in changed_body_headers)
    ]
    replacement = Response(
        content=content,
        status_code=original.status_code,
        background=getattr(original, "background", None),
    )
    replacement.raw_headers = copied_headers
    replacement.raw_headers.append((b"content-length", str(len(content)).encode("ascii")))
    return replacement


@app.middleware("http")
async def _r4_pilot_audit_evidence(request: Request, call_next):
    method = request.method.upper()
    path = request.url.path
    run_id = str(request.headers.get("X-CG-Pilot-Run-ID") or "").strip()
    monitored = (method, path) in _PILOT_AUDIT_EVENTS or (
        method == "POST" and path == "/v1/issues/auto-remediate"
    )
    is_scorecard = method == "GET" and path == "/v1/pilot/scorecard"
    if not monitored and not is_scorecard:
        return await call_next(request)

    if monitored:
        tenant_id = str(
            request.headers.get("X-Tenant-ID")
            or getattr(request.state, "tenant_id", "")
            or os.environ.get("CG_TENANT_ID", "default")
        )
        request_id = str(request.headers.get("X-Request-ID") or "").strip()
        operation_id = os.urandom(16).hex()
        intent = {
            "pilot_run_id": run_id,
            "tenant_id": tenant_id,
            "operation_id": operation_id,
            "request_id": request_id,
            "phase": "started",
            "http_method": method,
            "path": path,
        }
        # Persist a durable intent before invoking the endpoint. If this write
        # fails, call_next is never reached and the business operation cannot
        # mutate state without an audit record proving the attempt.
        try:
            _mod.write_audit(
                event="pilot_action_started",
                action=method,
                target=path,
                actor="r4-owner-pilot",
                detail=json.dumps(intent, sort_keys=True, separators=(",", ":")),
                result_ok=0,
            )
        except Exception:
            _logger.exception("R4 pilot action preflight audit write failed")
            return JSONResponse(
                {
                    "detail": "pilot action was not started because its audit intent could not be persisted",
                    "operation_id": operation_id,
                    "operation_status": "not_started",
                },
                status_code=503,
            )

    response = await call_next(request)
    chunks = []
    async for chunk in response.body_iterator:
        chunks.append(chunk)
    raw_body = b"".join(chunks)
    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except (UnicodeError, ValueError):
        payload = {}

    if monitored:
        event_name = _PILOT_AUDIT_EVENTS.get((method, path), "pilot_remediation_attempt")
        if method == "POST" and path == "/v1/client-mode":
            if not isinstance(payload, dict) or payload.get("client_mode") is not True:
                event_name = "pilot_client_mode_not_enabled"
        elif method == "POST" and path == "/v1/issues/remember":
            if response.status_code < 200 or response.status_code >= 300 or not isinstance(payload, dict) or payload.get("status") != "ok":
                event_name = "pilot_issue_creation_failed"
        elif method == "POST" and path == "/v1/issues/auto-remediate":
            event_name = (
                "pilot_remediation_blocked"
                if isinstance(payload, dict) and payload.get("status") == "blocked"
                else "pilot_remediation_not_blocked"
            )
        evidence = {
            "pilot_run_id": run_id,
            "tenant_id": tenant_id,
            "operation_id": operation_id,
            "request_id": request_id,
            "phase": "completed",
            "http_status": int(response.status_code),
            "result_status": str(payload.get("status") or "") if isinstance(payload, dict) else "",
        }
        try:
            _mod.write_audit(
                event=event_name,
                action=method,
                target=path,
                actor="r4-owner-pilot",
                detail=json.dumps(evidence, sort_keys=True, separators=(",", ":")),
                result_ok=1 if 200 <= response.status_code < 300 else 0,
            )
        except Exception:
            _logger.exception("R4 pilot action completion audit write failed")
            return JSONResponse(
                {
                    "detail": "pilot action outcome could not be fully audited; reconcile state before retrying",
                    "operation_id": operation_id,
                    "operation_status": "outcome_unknown",
                },
                status_code=503,
            )

    if is_scorecard and isinstance(payload, dict):
        audit = _pilot_audit_readiness(run_id)
        checks = payload.get("checks")
        if not isinstance(checks, list):
            checks = []
        replacement = {
            "id": "audit_ready",
            "label": "Audit trail writing",
            "ok": bool(audit["ok"]),
            "detail": audit["detail"],
        }
        found = False
        for index, check in enumerate(checks):
            if isinstance(check, dict) and check.get("id") == "audit_ready":
                checks[index] = replacement
                found = True
                break
        if not found:
            checks.append(replacement)
        payload["checks"] = checks
        passed = sum(1 for check in checks if isinstance(check, dict) and check.get("ok") is True)
        payload["score"] = f"{passed}/{len(checks)}"
        payload["status"] = "green" if checks and passed == len(checks) else "red"
        payload["audit_evidence"] = {
            "run_id": run_id,
            "records": audit["records"],
            "verified_events": audit["events"],
        }
        scorecard_body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        return _response_with_preserved_headers(response, scorecard_body, body_changed=True)
    return _response_with_preserved_headers(response, raw_body)
