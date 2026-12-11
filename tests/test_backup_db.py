"""Tests for reliable database backup behavior."""

import os
import sqlite3
from pathlib import Path

import pytest

from scripts import backup_db


def test_sqlite_backup_preserves_database_contents(tmp_path: Path):
    source = tmp_path / "source.db"
    with sqlite3.connect(source) as connection:
        connection.execute("CREATE TABLE events (id INTEGER PRIMARY KEY, name TEXT)")
        connection.execute("INSERT INTO events (name) VALUES ('security-event')")

    result = backup_db.backup_sqlite(str(source), tmp_path / "backups", "test")

    with sqlite3.connect(result) as connection:
        row = connection.execute("SELECT name FROM events").fetchone()
    assert row == ("security-event",)
    assert result.stat().st_size > 0


def test_sqlite_backup_refuses_missing_database(tmp_path: Path):
    with pytest.raises(FileNotFoundError):
        backup_db.backup_sqlite(
            str(tmp_path / "missing.db"), tmp_path / "backups", "test"
        )
    assert not (tmp_path / "backups").exists()


def test_postgres_backup_rejects_non_postgres_url(tmp_path: Path):
    with pytest.raises(ValueError, match="valid postgres"):
        backup_db.backup_postgres(
            "https://example.invalid/database", tmp_path / "backups", "test"
        )


def test_rotation_keeps_only_newest_backups(tmp_path: Path):
    files = [tmp_path / f"agentguard_{index}.dump" for index in range(3)]
    for index, path in enumerate(files):
        path.write_text(str(index), encoding="utf-8")
        os.utime(path, (index, index))

    backup_db.rotate(tmp_path, keep=2)

    assert sum(path.exists() for path in files) == 2
    assert not files[0].exists()


def test_main_rejects_missing_postgres_url(monkeypatch, tmp_path: Path):
    monkeypatch.setenv("AGENTGUARD_DB_TYPE", "postgres")
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.setattr("sys.argv", ["backup_db.py", "--dir", str(tmp_path)])

    with pytest.raises(RuntimeError, match="requires DATABASE_URL"):
        backup_db.main()


def test_main_rejects_invalid_retention(monkeypatch):
    monkeypatch.setattr("sys.argv", ["backup_db.py", "--keep", "0"])
    with pytest.raises(SystemExit):
        backup_db.main()
