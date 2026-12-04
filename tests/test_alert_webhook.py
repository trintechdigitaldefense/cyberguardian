from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "alert_webhook.py"


class Receiver:
    def __init__(self, response_code: int = 204):
        self.events = []
        self.response_code = response_code
        receiver = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                receiver.events.append({
                    "payload": json.loads(self.rfile.read(length)),
                    "authorization": self.headers.get("Authorization"),
                })
                self.send_response(receiver.response_code)
                self.end_headers()

            def log_message(self, *_args):
                return

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.server.server_port}/alerts"

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)


def invoke(state: Path, url: str, status: str, now: int, *failures: str, code: int = 0):
    env = {
        **os.environ,
        "CG_ALERT_ALLOW_HTTP_TEST": "1",
        "CG_ALERT_WEBHOOK_TOKEN": "test-secret-token",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    args = [
        sys.executable, str(SCRIPT),
        "--state-file", str(state),
        "--webhook-url", url,
        "--status", status,
        "--now", str(now),
    ]
    for failure in failures:
        args.extend(["--failure", failure])
    return subprocess.run(args, cwd=ROOT, env=env, text=True, capture_output=True, check=False)


def test_alert_deduplication_escalation_and_recovery(tmp_path: Path) -> None:
    receiver = Receiver()
    try:
        state = tmp_path / "monitoring-state.json"
        first = invoke(state, receiver.url, "unhealthy", 1000, "API health failed")
        assert first.returncode == 0, first.stderr
        assert json.loads(first.stdout)["severity"] == "warning"
        assert state.stat().st_mode & 0o077 == 0

        repeated = invoke(state, receiver.url, "unhealthy", 1100, "API health failed")
        assert repeated.returncode == 0, repeated.stderr
        assert json.loads(repeated.stdout)["sent"] is False
        assert len(receiver.events) == 1

        high = invoke(state, receiver.url, "unhealthy", 1300, "API health failed")
        assert high.returncode == 0, high.stderr
        assert json.loads(high.stdout)["severity"] == "high"

        critical = invoke(state, receiver.url, "unhealthy", 1900, "API health failed")
        assert critical.returncode == 0, critical.stderr
        assert json.loads(critical.stdout)["severity"] == "critical"

        recovered = invoke(state, receiver.url, "healthy", 2000)
        assert recovered.returncode == 0, recovered.stderr
        assert json.loads(recovered.stdout)["sent"] is True

        events = [item["payload"] for item in receiver.events]
        assert [item["severity"] for item in events] == ["warning", "high", "critical", "info"]
        assert events[-1]["event"] == "cyberguardian.health.recovered"
        assert all(item["authorization"] == "Bearer test-secret-token" for item in receiver.events)
    finally:
        receiver.close()


def test_failed_webhook_does_not_clear_alert_state(tmp_path: Path) -> None:
    receiver = Receiver(response_code=503)
    try:
        state = tmp_path / "monitoring-state.json"
        result = invoke(state, receiver.url, "unhealthy", 1000, "outbox unhealthy")
        assert result.returncode == 2
        assert "ALERT DELIVERY FAILED" in result.stderr
        assert not state.exists()
    finally:
        receiver.close()


def test_plain_http_webhook_is_rejected_without_test_override(tmp_path: Path) -> None:
    receiver = Receiver()
    try:
        env = {**os.environ, "CG_ALERT_ALLOW_HTTP_TEST": "0"}
        result = subprocess.run(
            [sys.executable, str(SCRIPT), "--state-file", str(tmp_path / "state.json"),
             "--webhook-url", receiver.url, "--status", "unhealthy",
             "--failure", "test"],
            cwd=ROOT, env=env, text=True, capture_output=True, check=False,
        )
        assert result.returncode == 2
        assert "must use HTTPS" in result.stderr
        assert not (tmp_path / "state.json").exists()
    finally:
        receiver.close()


def test_delivery_test_does_not_change_monitor_state(tmp_path: Path) -> None:
    receiver = Receiver()
    try:
        state = tmp_path / "monitoring-state.json"
        result = subprocess.run(
            [sys.executable, str(SCRIPT), "--test", "--webhook-url", receiver.url,
             "--now", "1000"],
            cwd=ROOT,
            env={**os.environ, "CG_ALERT_ALLOW_HTTP_TEST": "1"},
            text=True,
            capture_output=True,
            check=False,
        )
        assert result.returncode == 0, result.stderr
        assert json.loads(result.stdout)["event"] == "cyberguardian.health.test"
        assert receiver.events[0]["payload"]["status"] == "test"
        assert not state.exists()
    finally:
        receiver.close()
