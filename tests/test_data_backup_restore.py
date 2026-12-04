from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
BACKUP = ROOT / "scripts" / "backup_data.py"
RESTORE = ROOT / "scripts" / "restore_data.py"
sys.path.insert(0, str(ROOT / "control-plane" / "api"))
from audit_ledger import append_event


def make_data_dir(path: Path) -> Path:
    path.mkdir(mode=0o700)
    credentials = path / "credentials.json"
    credentials.write_text('{"synthetic": true}\n', encoding="utf-8")
    credentials.chmod(0o600)
    database = path / "cyberguardian.db"
    with sqlite3.connect(database) as conn:
        conn.execute("CREATE TABLE synthetic_events (id INTEGER PRIMARY KEY, value TEXT)")
        conn.execute("INSERT INTO synthetic_events(value) VALUES ('backup-test')")
    database.chmod(0o600)
    append_event(path / "audit_ledger.jsonl", {"kind": "synthetic-backup-test"})
    return path


def run_script(script: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(script), *map(str, args)],
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=False,
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
    )


def test_offline_backup_and_restore_round_trip(tmp_path: Path) -> None:
    source = make_data_dir(tmp_path / "live-data")
    backup_dir = tmp_path / "off-host-backups"

    backup = run_script(
        BACKUP,
        "--source", str(source),
        "--destination", str(backup_dir),
        "--services-stopped",
    )
    assert backup.returncode == 0, backup.stderr
    result = json.loads(backup.stdout)
    archive = Path(result["archive"])
    manifest = Path(result["manifest"])
    assert archive.is_file()
    assert manifest.is_file()
    assert archive.stat().st_mode & 0o077 == 0
    assert manifest.stat().st_mode & 0o077 == 0
    assert result["sqlite_databases"] == {"cyberguardian.db": "ok"}
    assert result["audit_records"] == 1

    destination = tmp_path / "restored-data"
    restored = run_script(
        RESTORE,
        "--archive", str(archive),
        "--manifest", str(manifest),
        "--destination", str(destination),
        "--runtime-uid", str(os.getuid()),
        "--runtime-gid", str(os.getgid()),
    )
    assert restored.returncode == 0, restored.stderr
    restored_result = json.loads(restored.stdout)
    assert restored_result["status"] == "restore_verified"
    assert (destination / "credentials.json").read_text(encoding="utf-8") == '{"synthetic": true}\n'
    assert (destination / "credentials.json").stat().st_mode & 0o077 == 0
    assert (destination / "credentials.json").stat().st_uid == os.getuid()
    assert (destination / "credentials.json").stat().st_gid == os.getgid()
    with sqlite3.connect(destination / "cyberguardian.db") as conn:
        assert conn.execute("SELECT value FROM synthetic_events").fetchone()[0] == "backup-test"


def test_backup_refuses_without_explicit_offline_attestation(tmp_path: Path) -> None:
    source = make_data_dir(tmp_path / "live-data")
    result = run_script(BACKUP, "--source", str(source), "--destination", str(tmp_path / "backups"))
    assert result.returncode != 0
    assert "services-stopped" in result.stderr


def test_backup_refuses_destination_inside_source(tmp_path: Path) -> None:
    source = make_data_dir(tmp_path / "live-data")
    result = run_script(
        BACKUP,
        "--source", str(source),
        "--destination", str(source / "backups"),
        "--services-stopped",
    )
    assert result.returncode != 0
    assert "outside the source" in result.stderr


def test_restore_refuses_existing_destination(tmp_path: Path) -> None:
    source = make_data_dir(tmp_path / "live-data")
    backup_dir = tmp_path / "backups"
    backup = run_script(
        BACKUP, "--source", str(source), "--destination", str(backup_dir), "--services-stopped"
    )
    assert backup.returncode == 0, backup.stderr
    result = json.loads(backup.stdout)
    destination = tmp_path / "existing"
    destination.mkdir()
    restored = run_script(
        RESTORE, "--archive", result["archive"], "--manifest", result["manifest"],
        "--destination", str(destination),
    )
    assert restored.returncode != 0
    assert "already exists" in restored.stderr


def test_restore_rejects_tampered_archive(tmp_path: Path) -> None:
    source = make_data_dir(tmp_path / "live-data")
    backup = run_script(
        BACKUP, "--source", str(source), "--destination", str(tmp_path / "backups"),
        "--services-stopped",
    )
    assert backup.returncode == 0, backup.stderr
    result = json.loads(backup.stdout)
    archive = Path(result["archive"])
    with archive.open("ab") as handle:
        handle.write(b"tamper")
    restored = run_script(
        RESTORE, "--archive", str(archive), "--manifest", result["manifest"],
        "--destination", str(tmp_path / "tampered-restore"),
    )
    assert restored.returncode != 0
    assert "SHA-256" in restored.stderr


def test_restore_rejects_archive_path_traversal(tmp_path: Path) -> None:
    import hashlib
    import io
    import tarfile

    archive = tmp_path / "malicious.tar.gz"
    payload = b"outside-data"
    with tarfile.open(archive, "w:gz") as tar:
        root = tarfile.TarInfo("data")
        root.type = tarfile.DIRTYPE
        root.mode = 0o700
        tar.addfile(root)
        member = tarfile.TarInfo("data/../../escape.txt")
        member.size = len(payload)
        member.mode = 0o600
        tar.addfile(member, io.BytesIO(payload))
    manifest = Path(str(archive) + ".manifest.json")
    manifest.write_text(json.dumps({
        "format": "cyberguardian-data-backup-v1",
        "archive": archive.name,
        "archive_sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
        "file_count": 1,
        "files": [{
            "path": "../escape.txt",
            "size": len(payload),
            "sha256": hashlib.sha256(payload).hexdigest(),
            "mode": 0o600,
        }],
        "sqlite_integrity": {},
        "audit_ledger": {"valid": True, "records": 0, "head": "0" * 64},
    }), encoding="utf-8")
    destination = tmp_path / "restore-target"
    result = run_script(
        RESTORE,
        "--archive", str(archive),
        "--manifest", str(manifest),
        "--destination", str(destination),
        "--runtime-uid", str(os.getuid()),
        "--runtime-gid", str(os.getgid()),
    )
    assert result.returncode != 0
    assert "unsafe archive path" in result.stderr
    assert not (tmp_path / "escape.txt").exists()
    assert not destination.exists()
