"""Cross-process integrity tests for the immutable audit ledger."""

from __future__ import annotations

import json
import multiprocessing
import os

import pytest


def _write_file_audit_events(path: str, worker: str, count: int) -> None:
    from agentguard.audit import ImmutableAuditLog

    log = ImmutableAuditLog(backup_file=path, sign_every=0)
    for index in range(count):
        log.log_event(
            "concurrent_test",
            "org",
            worker,
            f"{worker}:{index}",
            "recorded",
            {"worker": worker, "index": index},
        )


def _write_postgres_audit_events(
    database_url: str, backup_file: str, worker: str, count: int
) -> None:
    from agentguard.audit import ImmutableAuditLog

    log = ImmutableAuditLog(
        database_url=database_url,
        backup_file=backup_file,
        sign_every=0,
    )
    for index in range(count):
        log.log_event(
            "concurrent_test",
            "org",
            worker,
            f"{worker}:{index}",
            "recorded",
            {"worker": worker, "index": index},
        )


def _run_processes(target, args_list) -> None:
    context = multiprocessing.get_context("spawn")
    processes = [context.Process(target=target, args=args) for args in args_list]
    for process in processes:
        process.start()
    for process in processes:
        process.join(timeout=60)
    for process in processes:
        if process.is_alive():
            process.terminate()
            process.join()
            pytest.fail("audit writer process timed out")
        assert process.exitcode == 0


def test_file_only_audit_chain_is_serialized_across_processes(tmp_path):
    from agentguard.audit import ImmutableAuditLog

    backup = str(tmp_path / "audit.jsonl")
    _run_processes(
        _write_file_audit_events,
        [(backup, "worker-a", 20), (backup, "worker-b", 20)],
    )

    log = ImmutableAuditLog(backup_file=backup, sign_every=0)
    valid, report = log.verify_chain_full()
    assert valid, report
    assert report["entries_checked"] == 40

    with open(backup, encoding="utf-8") as fh:
        lines = [line for line in fh if line.strip()]
    assert len(lines) == 40
    entries = [json.loads(line) for line in lines]
    assert len({entry["event_id"] for entry in entries}) == 40


def test_postgres_audit_chain_is_serialized_across_processes(tmp_path, monkeypatch):
    database_url = os.getenv("AGENTGUARD_TEST_AUDIT_DATABASE_URL")
    if not database_url:
        pytest.skip("AGENTGUARD_TEST_AUDIT_DATABASE_URL is not configured")

    import psycopg

    from agentguard.audit import ImmutableAuditLog

    backup = str(tmp_path / "audit-postgres.jsonl")
    log = ImmutableAuditLog(
        database_url=database_url,
        backup_file=backup,
        sign_every=0,
    )
    with psycopg.connect(database_url) as conn:
        conn.execute("TRUNCATE TABLE audit_log RESTART IDENTITY")

    _run_processes(
        _write_postgres_audit_events,
        [
            (database_url, backup, "worker-a", 20),
            (database_url, backup, "worker-b", 20),
        ],
    )

    valid, report = log.verify_chain_full()
    assert valid, report
    assert report["entries_checked"] == 40

    # The JSONL backup must preserve the same unbranched sequence as PostgreSQL.
    file_log = ImmutableAuditLog(backup_file=backup, sign_every=0)
    file_valid, file_report = file_log.verify_chain_full()
    assert file_valid, file_report
    assert file_report["entries_checked"] == 40


def test_checkpoint_signing_failure_blocks_event_persistence(tmp_path, monkeypatch):
    from agentguard.audit import AuditCheckpointError, ImmutableAuditLog
    from agentguard.signing import DecisionSigner

    monkeypatch.setenv("AGENTGUARD_ALLOW_EPHEMERAL_SIGNING_KEY", "true")
    signer = DecisionSigner()
    backup = tmp_path / "audit.jsonl"
    log = ImmutableAuditLog(
        backup_file=str(backup),
        signing_key_pem=signer.export_private_pem(),
        sign_every=1,
    )

    def fail_signing(_entry):
        raise RuntimeError("simulated signing failure")

    monkeypatch.setattr(log, "_sign_checkpoint", fail_signing)

    with pytest.raises(AuditCheckpointError, match="checkpoint could not be signed"):
        log.log_event("security_test", "org", "agent", "resource", "blocked", {})

    assert not backup.exists() or backup.read_text(encoding="utf-8") == ""
    status = log.status()
    assert status["state"] == "AUDIT_DEGRADED"
    assert status["checkpoint_failures"] == 1
    assert status["last_error"] == "checkpoint_signing_failed"


def test_configured_postgres_failure_does_not_fall_back_to_local_file(
    tmp_path, monkeypatch
):
    from agentguard import audit

    monkeypatch.setattr(audit, "PSYCOPG_AVAILABLE", True)

    def unavailable_database(_database_url):
        raise OSError("database unavailable")

    monkeypatch.setattr(audit.psycopg, "connect", unavailable_database)

    with pytest.raises(
        audit.AuditPersistenceError,
        match="refusing to fall back to a process-local file",
    ):
        audit.ImmutableAuditLog(
            database_url="postgresql://unavailable",
            backup_file=str(tmp_path / "audit.jsonl"),
        )


def test_distributed_writer_lock_failure_marks_audit_degraded(tmp_path, monkeypatch):
    from agentguard import audit

    log = audit.ImmutableAuditLog(
        backup_file=str(tmp_path / "audit.jsonl"),
        sign_every=0,
    )
    monkeypatch.setattr(audit, "PSYCOPG_AVAILABLE", True)

    def unavailable_database(_database_url):
        raise OSError("database unavailable")

    monkeypatch.setattr(audit.psycopg, "connect", unavailable_database)
    log.database_url = "postgresql://unavailable"

    with pytest.raises(
        audit.AuditPersistenceError,
        match="distributed audit writer lock",
    ):
        log.log_event("security_test", "org", "agent", "resource", "blocked", {})

    assert log.status()["state"] == "AUDIT_DEGRADED"
    assert log.status()["last_error"] == "writer_lock_failed"
    assert not (tmp_path / "audit.jsonl").exists()


def test_audit_stats_exposes_degraded_writer_and_checkpoint_health(tmp_path):
    from agentguard.audit import ImmutableAuditLog

    log = ImmutableAuditLog(
        backup_file=str(tmp_path / "audit.jsonl"),
        sign_every=0,
    )
    log.degraded = True
    log.checkpoint_failures = 2
    log.last_error = "checkpoint_signing_failed"

    stats = log.get_stats()

    assert stats["health"] == {
        "state": "AUDIT_DEGRADED",
        "persist_failures": 0,
        "on_failure": "degrade",
        "checkpoint_failures": 2,
        "last_error": "checkpoint_signing_failed",
    }


def test_configured_postgres_read_failure_never_uses_stale_jsonl_backup(
    tmp_path, monkeypatch
):
    from agentguard import audit

    backup = tmp_path / "audit.jsonl"
    log = audit.ImmutableAuditLog(backup_file=str(backup), sign_every=0)
    log.log_event("security_test", "org", "agent", "resource", "recorded", {})
    assert backup.exists()

    monkeypatch.setattr(audit, "PSYCOPG_AVAILABLE", True)

    def unavailable_database(_database_url):
        raise OSError("database unavailable")

    monkeypatch.setattr(audit.psycopg, "connect", unavailable_database)
    log.database_url = "postgresql://unavailable"

    with pytest.raises(audit.AuditPersistenceError, match="canonical PostgreSQL"):
        log.verify_chain()
    with pytest.raises(audit.AuditPersistenceError, match="canonical PostgreSQL"):
        list(log._stream_entries())
    with pytest.raises(audit.AuditPersistenceError, match="canonical PostgreSQL"):
        log.query(org_id="org")
    with pytest.raises(audit.AuditPersistenceError, match="canonical PostgreSQL"):
        log.chain_summary()
    with pytest.raises(audit.AuditPersistenceError, match="canonical PostgreSQL"):
        log.aggregate_org("org", 0, 9999999999)

    stats = log.get_stats()
    assert stats["storage_error"] == "postgres_stats_failed"
    assert stats["chain_intact"] is None
    assert stats["health"]["state"] == "AUDIT_DEGRADED"
