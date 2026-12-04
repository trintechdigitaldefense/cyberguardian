#!/usr/bin/env python3
"""Send deduplicated CyberGuardian health alerts to an HTTPS JSON webhook."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import socket
import sys
import tempfile
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

SEVERITY_RANK = {"warning": 1, "high": 2, "critical": 3, "info": 0}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _validate_url(url: str) -> None:
    parsed = urlparse(url)
    if not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("webhook URL is malformed or contains user information")
    if parsed.scheme == "https":
        return
    local_hosts = {"localhost", "127.0.0.1", "::1"}
    if (
        parsed.scheme == "http"
        and os.environ.get("CG_ALERT_ALLOW_HTTP_TEST") == "1"
        and parsed.hostname in local_hosts
    ):
        return
    raise ValueError("alert webhook must use HTTPS")


def _read_state(path: Path) -> dict:
    if path.is_symlink():
        raise RuntimeError("monitor state file must not be a symbolic link")
    if not path.exists():
        return {}
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError("monitor state file is unreadable or invalid") from exc
    if not isinstance(value, dict):
        raise RuntimeError("monitor state file must contain a JSON object")
    return value


def _write_state(path: Path, state: dict) -> None:
    if path.parent.is_symlink() or path.is_symlink():
        raise RuntimeError("monitor state path must not traverse a symbolic link")
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, temporary_name = tempfile.mkstemp(
        prefix=path.name + ".", suffix=".tmp", dir=str(path.parent)
    )
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(state, handle, sort_keys=True, separators=(",", ":"))
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary_name, path)
        os.chmod(path, 0o600)
        dir_fd = os.open(str(path.parent), os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    finally:
        try:
            os.unlink(temporary_name)
        except FileNotFoundError:
            pass


def _send(url: str, token: str | None, payload: dict) -> None:
    _validate_url(url)
    body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": "CyberGuardian-HealthMonitor/1.0",
    }
    if token:
        headers["Authorization"] = "Bearer " + token
    request = urllib.request.Request(url, data=body, headers=headers, method="POST")
    opener = urllib.request.build_opener(NoRedirect())
    try:
        with opener.open(request, timeout=10) as response:
            if not 200 <= response.status < 300:
                raise RuntimeError(f"alert webhook returned HTTP {response.status}")
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise RuntimeError("alert webhook delivery failed") from exc


def handle_alert(
    *,
    state_path: Path,
    webhook_url: str,
    token: str | None,
    status: str,
    failures: list[str],
    now: float | None = None,
) -> dict:
    if status not in {"healthy", "unhealthy"}:
        raise ValueError("status must be healthy or unhealthy")
    timestamp = time.time() if now is None else float(now)
    state = _read_state(state_path)
    previous = state.get("status")
    safe_failures = [str(item).replace("\n", " ")[:160] for item in failures[:30]]
    event = None

    if status == "healthy":
        if previous == "unhealthy":
            event = {
                "event": "cyberguardian.health.recovered",
                "status": "healthy",
                "severity": "info",
                "host": socket.gethostname(),
                "timestamp_utc": datetime.fromtimestamp(timestamp, timezone.utc).isoformat(),
                "failures": state.get("failures", []),
                "message": "CyberGuardian monitored services have recovered.",
            }
            _send(webhook_url, token, event)
        new_state = {
            "status": "healthy",
            "first_failed_at": None,
            "last_alert_at": timestamp if event else state.get("last_alert_at"),
            "last_severity": "info" if event else state.get("last_severity", "info"),
            "failures": [],
        }
        _write_state(state_path, new_state)
        return {"sent": event is not None, "status": "healthy"}

    first_failed = timestamp if previous != "unhealthy" else float(state.get("first_failed_at", timestamp))
    elapsed = max(0.0, timestamp - first_failed)
    severity = "critical" if elapsed >= 900 else "high" if elapsed >= 300 else "warning"
    last_alert_at = state.get("last_alert_at")
    last_severity = state.get("last_severity")
    due = (
        previous != "unhealthy"
        or SEVERITY_RANK[severity] > SEVERITY_RANK.get(str(last_severity), 0)
        or last_alert_at is None
        or timestamp - float(last_alert_at) >= 3600
    )
    if due:
        alert_id = hashlib.sha256(
            f"{socket.gethostname()}:{first_failed}:{severity}".encode("utf-8")
        ).hexdigest()
        event = {
            "event": "cyberguardian.health.alert",
            "alert_id": alert_id,
            "status": "unhealthy",
            "severity": severity,
            "host": socket.gethostname(),
            "timestamp_utc": datetime.fromtimestamp(timestamp, timezone.utc).isoformat(),
            "duration_seconds": int(elapsed),
            "failures": safe_failures,
            "message": "CyberGuardian health check reports one or more failures.",
        }
        _send(webhook_url, token, event)
        last_alert_at = timestamp
        last_severity = severity

    new_state = {
        "status": "unhealthy",
        "first_failed_at": first_failed,
        "last_alert_at": last_alert_at,
        "last_severity": last_severity,
        "failures": safe_failures,
    }
    _write_state(state_path, new_state)
    return {"sent": event is not None, "status": "unhealthy", "severity": severity}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-file")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--status", choices=("healthy", "unhealthy"))
    mode.add_argument("--test", action="store_true", help="Send a harmless delivery-test event without changing monitor state")
    parser.add_argument("--failure", action="append", default=[])
    parser.add_argument("--webhook-url", default=os.environ.get("CG_ALERT_WEBHOOK_URL"))
    parser.add_argument("--now", type=float, default=None, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if not args.webhook_url:
        parser.error("CG_ALERT_WEBHOOK_URL or --webhook-url is required")
    try:
        if args.test:
            timestamp = time.time() if args.now is None else float(args.now)
            payload = {
                "event": "cyberguardian.health.test",
                "status": "test",
                "severity": "info",
                "host": socket.gethostname(),
                "timestamp_utc": datetime.fromtimestamp(timestamp, timezone.utc).isoformat(),
                "message": "CyberGuardian alert-delivery test. No incident is being reported.",
            }
            _send(args.webhook_url, os.environ.get("CG_ALERT_WEBHOOK_TOKEN"), payload)
            result = {"sent": True, "event": payload["event"]}
        else:
            if not args.state_file:
                parser.error("--state-file is required with --status")
            result = handle_alert(
                state_path=Path(args.state_file).expanduser(),
                webhook_url=args.webhook_url,
                token=os.environ.get("CG_ALERT_WEBHOOK_TOKEN"),
                status=args.status,
                failures=args.failure,
                now=args.now,
            )
        print(json.dumps(result, sort_keys=True))
        return 0
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"ALERT DELIVERY FAILED: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
