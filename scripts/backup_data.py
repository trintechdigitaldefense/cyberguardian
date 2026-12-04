#!/usr/bin/env python3
"""Create a verified offline archive of CyberGuardian's complete data directory.

This command never stops services. The operator must stop them first and pass
--services-stopped; known local service ports are also checked before copying.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import socket
import sqlite3
import stat
import subprocess
import sys
import tarfile
import tempfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "control-plane" / "api"))
from audit_ledger import _verify_ledger_unlocked  # noqa: E402


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def check_services_stopped() -> None:
    active = []
    for port in (3000, 8001, 8002, 8080):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.2)
            if sock.connect_ex(("127.0.0.1", port)) == 0:
                active.append(port)
    if active:
        raise RuntimeError(f"service ports still accept connections: {active}")
    pgrep = subprocess.run(
        ["pgrep", "-af", "outbox_worker.py|uvicorn main:app"],
        capture_output=True, text=True, check=False,
    )
    if pgrep.returncode == 0 and pgrep.stdout.strip():
        raise RuntimeError("CyberGuardian worker/API processes still appear to be running")
    project = os.environ.get("CG_COMPOSE_PROJECT")
    if project:
        compose_file = ROOT / "deploy" / "docker" / "docker-compose.yml"
        result = subprocess.run(
            ["docker", "compose", "-p", project, "-f", str(compose_file),
             "ps", "--status", "running", "--services"],
            capture_output=True, text=True, check=False,
        )
        if result.returncode != 0:
            raise RuntimeError("cannot verify Compose services are stopped; inspect Docker and retry")
        if result.stdout.strip():
            raise RuntimeError(f"Compose services are still running: {result.stdout.strip()}")


def inspect_databases(source: Path) -> dict[str, str]:
    results = {}
    for path in sorted(source.rglob("*")):
        if not path.is_file() or path.suffix.lower() not in {".db", ".sqlite", ".sqlite3"}:
            continue
        uri = "file:" + quote(str(path.resolve())) + "?mode=ro"
        try:
            with sqlite3.connect(uri, uri=True, timeout=5) as conn:
                row = conn.execute("PRAGMA integrity_check").fetchone()
        except sqlite3.Error as exc:
            raise RuntimeError(f"SQLite integrity check failed for {path.name}: {exc}") from exc
        result = row[0] if row else "no result"
        if result != "ok":
            raise RuntimeError(f"SQLite integrity check failed for {path.name}: {result}")
        results[path.relative_to(source).as_posix()] = result
    return results


def verify_archive_contents(archive_path: Path, expected_files: list[dict]) -> None:
    expected = {item["path"]: item for item in expected_files}
    observed = {}
    with tarfile.open(archive_path, "r:gz") as archive:
        for member in archive.getmembers():
            name = PurePosixPath(member.name)
            if name.is_absolute() or not name.parts or any(part in {"", ".", ".."} for part in name.parts):
                raise RuntimeError(f"unsafe path in generated archive: {member.name}")
            if name.parts[0] != "data":
                raise RuntimeError(f"unexpected root in generated archive: {member.name}")
            if member.isdir():
                continue
            if not member.isfile():
                raise RuntimeError(f"special file in generated archive: {member.name}")
            relative = PurePosixPath(*name.parts[1:]).as_posix()
            source = archive.extractfile(member)
            if not relative or source is None:
                raise RuntimeError(f"cannot read generated archive member: {member.name}")
            digest = hashlib.sha256()
            size = 0
            with source:
                for chunk in iter(lambda: source.read(1024 * 1024), b""):
                    digest.update(chunk)
                    size += len(chunk)
            record = expected.get(relative)
            if record is None or size != int(record["size"]) or digest.hexdigest() != record["sha256"]:
                raise RuntimeError(f"generated archive content differs from source manifest: {relative}")
            if relative in observed:
                raise RuntimeError(f"duplicate file in generated archive: {relative}")
            observed[relative] = True
    if set(observed) != set(expected):
        raise RuntimeError("generated archive file list differs from source manifest")


def list_source_files(source: Path) -> list[dict]:
    files = []
    for path in sorted(source.rglob("*")):
        if path.is_symlink():
            raise RuntimeError(f"symbolic links are not permitted in backup data: {path}")
        if path.is_dir():
            continue
        if not path.is_file():
            raise RuntimeError(f"special file is not permitted in backup data: {path}")
        info = path.stat(follow_symlinks=False)
        files.append({
            "path": path.relative_to(source).as_posix(),
            "size": info.st_size,
            "sha256": sha256_file(path),
            "mode": stat.S_IMODE(info.st_mode),
        })
    return files


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", default=os.environ.get("CG_DATA_DIR", str(ROOT / "data")))
    parser.add_argument("--destination", required=True, help="Dedicated private backup directory outside the live data directory")
    parser.add_argument("--services-stopped", action="store_true", required=True,
                        help="Operator attestation that all CyberGuardian services and workers are stopped")
    args = parser.parse_args(argv)

    source = Path(args.source).expanduser()
    if source.is_symlink() or not source.is_dir():
        parser.error(f"source must be an existing real directory: {source}")
    source = source.resolve()
    destination = Path(args.destination).expanduser()
    if destination.is_symlink():
        parser.error("backup destination must not be a symbolic link")
    destination = destination.resolve()
    if destination == source or source in destination.parents:
        parser.error("backup destination must be outside the source data directory")
    destination.mkdir(parents=True, exist_ok=True, mode=0o700)
    if stat.S_IMODE(destination.stat().st_mode) & 0o077:
        parser.error("backup destination permissions must be private (0700 or stricter)")

    try:
        check_services_stopped()
        files = list_source_files(source)
        databases = inspect_databases(source)
        ledger_path = source / "audit_ledger.jsonl"
        ledger_status = _verify_ledger_unlocked(ledger_path) if ledger_path.exists() else {
            "valid": True, "records": 0, "head": "0" * 64
        }
        if not ledger_status.get("valid"):
            raise RuntimeError(f"audit ledger integrity check failed: {ledger_status.get('error')}")

        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        archive_path = destination / f"cyberguardian-data-{stamp}.tar.gz"
        manifest_path = Path(str(archive_path) + ".manifest.json")
        if archive_path.exists() or manifest_path.exists():
            raise RuntimeError("backup output already exists; refusing to overwrite")

        fd, temporary_name = tempfile.mkstemp(prefix=".cg-backup-", suffix=".tar.gz", dir=destination)
        os.close(fd)
        temporary = Path(temporary_name)
        try:
            with tarfile.open(temporary, "w:gz", compresslevel=6) as archive:
                archive.add(source, arcname="data", recursive=True)
            os.chmod(temporary, 0o600)
            verify_archive_contents(temporary, files)
            os.replace(temporary, archive_path)
        finally:
            temporary.unlink(missing_ok=True)

        manifest = {
            "format": "cyberguardian-data-backup-v1",
            "created_at_utc": datetime.now(timezone.utc).isoformat(),
            "source_data_directory": str(source),
            "archive": archive_path.name,
            "archive_sha256": sha256_file(archive_path),
            "file_count": len(files),
            "files": files,
            "sqlite_integrity": databases,
            "audit_ledger": {
                "valid": True,
                "records": ledger_status["records"],
                "head": ledger_status["head"],
            },
            "services_stopped_attested": True,
        }
        fd, manifest_tmp_name = tempfile.mkstemp(prefix=".cg-manifest-", suffix=".tmp", dir=destination)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(manifest, handle, sort_keys=True, separators=(",", ":"))
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(manifest_tmp_name, manifest_path)
        finally:
            Path(manifest_tmp_name).unlink(missing_ok=True)

        print(json.dumps({
            "status": "backup_created",
            "archive": str(archive_path),
            "manifest": str(manifest_path),
            "sha256": manifest["archive_sha256"],
            "files": len(files),
            "sqlite_databases": databases,
            "audit_records": ledger_status["records"],
        }, sort_keys=True))
        return 0
    except (OSError, RuntimeError, sqlite3.Error, tarfile.TarError) as exc:
        print(f"BACKUP FAILED: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
