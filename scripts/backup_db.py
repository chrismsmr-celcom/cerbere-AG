"""Reliable AgentGuard database backups.

PostgreSQL backups use pg_dump's custom format. SQLite backups use SQLite's
online backup API so a live database is copied consistently.
"""

import argparse
import os
import sqlite3
import subprocess
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse


def log(message: str) -> None:
    print(f"[backup] {message}")


def _atomic_target(backup_dir: Path, filename: str) -> tuple[Path, Path]:
    final_path = backup_dir / filename
    temporary_path = backup_dir / f".{filename}.partial"
    return temporary_path, final_path


def backup_postgres(database_url: str, backup_dir: Path, timestamp: str) -> Path:
    """Create an atomic PostgreSQL dump without exposing credentials in argv."""
    parsed = urlparse(database_url)
    if parsed.scheme not in {"postgres", "postgresql"} or not parsed.hostname:
        raise ValueError(
            "DATABASE_URL must be a valid postgres:// or postgresql:// URL"
        )
    database_name = unquote(parsed.path.lstrip("/"))
    if not database_name:
        raise ValueError("DATABASE_URL must include a database name")

    env = os.environ.copy()
    env.update(
        {
            "PGHOST": parsed.hostname,
            "PGPORT": str(parsed.port or 5432),
            "PGUSER": unquote(parsed.username or "postgres"),
            "PGDATABASE": database_name,
            "PGPASSWORD": unquote(parsed.password or ""),
        }
    )
    query = parse_qs(parsed.query)
    if query.get("sslmode"):
        env["PGSSLMODE"] = query["sslmode"][0]

    backup_dir.mkdir(parents=True, exist_ok=True)
    temporary_path, final_path = _atomic_target(
        backup_dir, f"agentguard_pg_{timestamp}.dump"
    )
    command = ["pg_dump", "--format=custom", "--no-owner", "--no-privileges"]

    try:
        log(f"Creating PostgreSQL dump: {final_path.name}")
        with temporary_path.open("wb") as output:
            subprocess.run(command, env=env, stdout=output, check=True)
        if temporary_path.stat().st_size == 0:
            raise RuntimeError("pg_dump produced an empty backup")
        temporary_path.replace(final_path)
    except Exception:
        temporary_path.unlink(missing_ok=True)
        raise
    return final_path


def backup_sqlite(db_path: str, backup_dir: Path, timestamp: str) -> Path:
    """Create a consistent SQLite backup; never create a fake empty database."""
    source_path = Path(db_path)
    if not source_path.is_file():
        raise FileNotFoundError(f"SQLite database does not exist: {source_path}")

    backup_dir.mkdir(parents=True, exist_ok=True)
    temporary_path, final_path = _atomic_target(
        backup_dir, f"agentguard_sqlite_{timestamp}.db"
    )
    try:
        log(f"Creating SQLite backup: {final_path.name}")
        with (
            closing(
                sqlite3.connect(f"file:{source_path.resolve()}?mode=ro", uri=True)
            ) as source,
            closing(sqlite3.connect(temporary_path)) as destination,
        ):
            source.backup(destination)
            integrity = destination.execute("PRAGMA integrity_check").fetchone()
            if not integrity or integrity[0] != "ok":
                raise RuntimeError("SQLite backup failed its integrity check")
        if temporary_path.stat().st_size == 0:
            raise RuntimeError("SQLite backup is empty")
        temporary_path.replace(final_path)
    except Exception:
        temporary_path.unlink(missing_ok=True)
        raise
    return final_path


def rotate(backup_dir: Path, keep: int) -> None:
    """Keep only the newest generated backup files."""
    backups = sorted(
        backup_dir.glob("agentguard_*"),
        key=lambda path: (path.stat().st_mtime_ns, path.name),
        reverse=True,
    )
    for old_backup in backups[keep:]:
        if old_backup.is_file():
            log(f"Rotation: removing {old_backup.name}")
            old_backup.unlink()


def main() -> None:
    parser = argparse.ArgumentParser(description="AgentGuard database backup")
    parser.add_argument("--dir", type=Path, default=Path("backups"))
    parser.add_argument("--keep", type=int, default=30)
    args = parser.parse_args()

    if not 1 <= args.keep <= 365:
        parser.error("--keep must be between 1 and 365")

    db_type = os.environ.get("AGENTGUARD_DB_TYPE", "postgres").strip().lower()
    database_url = os.environ.get("DATABASE_URL", "").strip()
    db_path = os.environ.get("AGENTGUARD_DB_PATH", "").strip()
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")

    if db_type == "postgres":
        if not database_url:
            raise RuntimeError(
                "AGENTGUARD_DB_TYPE=postgres requires DATABASE_URL; refusing SQLite fallback"
            )
        backup_file = backup_postgres(database_url, args.dir, timestamp)
    elif db_type == "sqlite":
        if not db_path:
            raise RuntimeError("AGENTGUARD_DB_TYPE=sqlite requires AGENTGUARD_DB_PATH")
        backup_file = backup_sqlite(db_path, args.dir, timestamp)
    else:
        raise ValueError("AGENTGUARD_DB_TYPE must be either 'postgres' or 'sqlite'")

    size_mb = backup_file.stat().st_size / 1024 / 1024
    log(f"Backup created: {backup_file.name} ({size_mb:.2f} MB)")
    rotate(args.dir, args.keep)
    log("Backup completed successfully")


if __name__ == "__main__":
    main()
