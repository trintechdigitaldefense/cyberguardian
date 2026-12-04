#!/usr/bin/env python3
"""Restore a CyberGuardian data archive into a new, empty destination."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sqlite3
import sys
import tarfile
import tempfile
from pathlib import Path, PurePosixPath
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "control-plane" / "api"))
from audit_ledger import verify_ledger  # noqa: E402


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_databases(data_dir: Path) -> dict[str, str]:
    results = {}
    for path in sorted(data_dir.rglob("*")):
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
        results[path.relative_to(data_dir).as_posix()] = result
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", required=True)
    parser.add_argument("--manifest", default=None)
    parser.add_argument("--destination", required=True, help="New path; existing directories are never overwritten")
    parser.add_argument("--runtime-uid", type=int, default=10001)
    parser.add_argument("--runtime-gid", type=int, default=10001)
    args = parser.parse_args(argv)

    archive_path = Path(args.archive).expanduser().resolve()
    manifest_path = Path(args.manifest).expanduser().resolve() if args.manifest else Path(str(archive_path) + ".manifest.json")
    destination = Path(args.destination).expanduser()
    if not archive_path.is_file() or not manifest_path.is_file():
        parser.error("archive and manifest must both exist")
    if destination.exists() or destination.is_symlink():
        parser.error("restore destination already exists; refusing to overwrite")
    parent = destination.parent.resolve()
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    destination = parent / destination.name

    temporary = Path(tempfile.mkdtemp(prefix=".cg-restore-", dir=parent))
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if manifest.get("format") != "cyberguardian-data-backup-v1":
            raise RuntimeError("unsupported backup manifest format")
        if manifest.get("archive") != archive_path.name:
            raise RuntimeError("manifest archive name does not match")
        if sha256_file(archive_path) != manifest.get("archive_sha256"):
            raise RuntimeError("archive SHA-256 verification failed")

        expected = {item["path"]: item for item in manifest.get("files", [])}
        if len(expected) != int(manifest.get("file_count", -1)):
            raise RuntimeError("manifest file count is inconsistent")
        with tarfile.open(archive_path, "r:gz") as archive:
            members = archive.getmembers()
            regular = {}
            directories = []
            for member in members:
                name = PurePosixPath(member.name)
                if name.is_absolute() or not name.parts or any(part in {"", ".", ".."} for part in name.parts):
                    raise RuntimeError(f"unsafe archive path: {member.name}")
                if name.parts[0] != "data":
                    raise RuntimeError(f"unexpected archive root: {member.name}")
                if member.issym() or member.islnk() or member.isdev() or member.isfifo():
                    raise RuntimeError(f"unsupported special archive member: {member.name}")
                if member.isdir():
                    directories.append(name)
                elif member.isfile():
                    relative = PurePosixPath(*name.parts[1:]).as_posix()
                    if not relative or relative in regular:
                        raise RuntimeError(f"duplicate or invalid archive file: {member.name}")
                    regular[relative] = member
                else:
                    raise RuntimeError(f"unsupported archive member: {member.name}")

            if set(regular) != set(expected):
                raise RuntimeError("archive file list does not match manifest")

            data_root = temporary / "data"
            data_root.mkdir(mode=0o700)
            for directory in sorted(directories, key=lambda item: len(item.parts)):
                if len(directory.parts) == 1:
                    continue
                target = temporary.joinpath(*directory.parts)
                target.mkdir(mode=0o700, parents=True, exist_ok=True)
                if target.is_symlink():
                    raise RuntimeError("symlink appeared during restore")

            for relative, member in regular.items():
                record = expected[relative]
                if int(record["size"]) != member.size:
                    raise RuntimeError(f"archive size mismatch: {relative}")
                target = data_root.joinpath(*PurePosixPath(relative).parts)
                target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                if target.is_symlink():
                    raise RuntimeError(f"restore target is a symlink: {relative}")
                source = archive.extractfile(member)
                if source is None:
                    raise RuntimeError(f"cannot read archive member: {relative}")
                with source, target.open("xb") as output:
                    shutil.copyfileobj(source, output)
                os.chmod(target, 0o600)
                if sha256_file(target) != record["sha256"]:
                    raise RuntimeError(f"restored file hash mismatch: {relative}")

        databases = verify_databases(data_root)
        ledger = data_root / "audit_ledger.jsonl"
        ledger_status = verify_ledger(ledger) if ledger.exists() else {
            "valid": True, "records": 0, "head": "0" * 64
        }
        expected_ledger = manifest.get("audit_ledger", {})
        if not ledger_status.get("valid"):
            raise RuntimeError("restored audit ledger failed integrity verification")
        if (
            int(ledger_status.get("records", -1)) != int(expected_ledger.get("records", -2))
            or ledger_status.get("head") != expected_ledger.get("head")
        ):
            raise RuntimeError("restored audit ledger head or record count differs from manifest")
        if databases != manifest.get("sqlite_integrity", {}):
            raise RuntimeError("restored SQLite database set differs from manifest")

        current_uid = os.geteuid()
        current_gid = os.getegid()
        if current_uid == 0:
            for path in [data_root, *data_root.rglob("*")]:
                os.chown(path, args.runtime_uid, args.runtime_gid, follow_symlinks=False)
        elif current_uid != args.runtime_uid or current_gid != args.runtime_gid:
            raise RuntimeError(
                "restore must run as root or as the target container runtime UID/GID"
            )
        os.chmod(data_root, 0o700)
        os.replace(data_root, destination)
        print(json.dumps({
            "status": "restore_verified",
            "destination": str(destination),
            "files": len(expected),
            "sqlite_databases": databases,
            "audit_records": ledger_status["records"],\n            "runtime_uid": args.runtime_uid,\n            "runtime_gid": args.runtime_gid,
        }, sort_keys=True))
        return 0
    except (OSError, ValueError, KeyError, json.JSONDecodeError, RuntimeError, sqlite3.Error, tarfile.TarError) as exc:
        print(f"RESTORE FAILED: {exc}", file=sys.stderr)
        return 1
    finally:
        shutil.rmtree(temporary, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
