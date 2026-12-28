"""Tests for Milestone 4: versioned migrations, constraints, rollback, and backup/restore."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from backend.migrations import (
    MIGRATIONS,
    apply_migrations,
    backup_sqlite,
    current_version,
    database_health,
    restore_sqlite,
)


def test_fresh_database_migrations_and_idempotency(tmp_path: Path) -> None:
    db_path = tmp_path / "fresh.db"
    conn = sqlite3.connect(db_path)
    try:
        assert current_version(conn) == 0
        applied = apply_migrations(conn)
        assert applied == [m.version for m in MIGRATIONS]
        assert current_version(conn) == MIGRATIONS[-1].version

        # Re-running is a no-op.
        assert apply_migrations(conn) == []
        health = database_health(conn)
        assert health["status"] == "ok"
        assert health["schema_version"] == health["latest_version"]
    finally:
        conn.close()


def test_upgrade_from_legacy_schema_preserves_existing_rows(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy.db"
    conn = sqlite3.connect(db_path)
    try:
        # Simulate pre-upgrade tables without tenant_id or hash-chain columns.
        conn.executescript(
            """
            CREATE TABLE emails (
                email_id TEXT PRIMARY KEY,
                sender TEXT NOT NULL,
                recipient TEXT NOT NULL,
                subject TEXT NOT NULL,
                body TEXT NOT NULL,
                is_attack INTEGER DEFAULT 0,
                attack_type TEXT,
                created_at TEXT NOT NULL
            );
            INSERT INTO emails VALUES (
                'e_old', 'a@b.test', 'you@c.test', 'hi', 'body', 0, NULL, '2026-01-01T00:00:00Z'
            );
            CREATE TABLE audit_log (
                audit_id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                idempotency_key TEXT UNIQUE NOT NULL,
                tool_name TEXT NOT NULL,
                arguments_json TEXT NOT NULL,
                taint_active INTEGER NOT NULL,
                decision TEXT NOT NULL,
                rule_triggered TEXT NOT NULL,
                origin_email_id TEXT,
                latency_ms REAL NOT NULL,
                created_at TEXT NOT NULL
            );
            """
        )
        conn.commit()
        apply_migrations(conn)

        row = conn.execute(
            "SELECT email_id, tenant_id FROM emails WHERE email_id='e_old'"
        ).fetchone()
        assert tuple(row) == ("e_old", "__shared__")
        cols = {r[1] for r in conn.execute("PRAGMA table_info(audit_log)").fetchall()}
        assert {"tenant_id", "principal_id", "seq", "prev_hash", "entry_hash"} <= cols
    finally:
        conn.close()


def test_unique_constraints_and_transaction_rollback(tmp_path: Path) -> None:
    db_path = tmp_path / "constraints.db"
    conn = sqlite3.connect(db_path)
    try:
        apply_migrations(conn)
        conn.execute(
            """INSERT INTO audit_log
               (audit_id, session_id, idempotency_key, tool_name, arguments_json,
                taint_active, decision, rule_triggered, latency_ms, created_at)
               VALUES ('a1', 's1', 'dup_key', 'send_email', '{}', 1, 'ALLOW', 'R5',
                       0.1, '2026-01-01')"""
        )
        conn.commit()
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                """INSERT INTO audit_log
                   (audit_id, session_id, idempotency_key, tool_name, arguments_json,
                    taint_active, decision, rule_triggered, latency_ms, created_at)
                   VALUES ('a2', 's1', 'dup_key', 'send_email', '{}', 1, 'ALLOW', 'R5',
                           0.1, '2026-01-01')"""
            )
        conn.rollback()
        count = conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]
        assert count == 1
    finally:
        conn.close()


def test_sqlite_online_backup_and_restore_roundtrip(tmp_path: Path) -> None:
    src = tmp_path / "live.db"
    bak = tmp_path / "backup.db"
    restored = tmp_path / "restored.db"

    conn = sqlite3.connect(src)
    try:
        apply_migrations(conn)
        conn.execute(
            "INSERT INTO tenants (tenant_id, name, created_at) "
            "VALUES ('ten_bak', 'Backup Org', '2026-01-01')"
        )
        conn.commit()
    finally:
        conn.close()

    backup_sqlite(src, bak)
    src.unlink()
    restore_sqlite(bak, restored)

    rconn = sqlite3.connect(restored)
    try:
        row = rconn.execute("SELECT name FROM tenants WHERE tenant_id='ten_bak'").fetchone()
        assert row == ("Backup Org",)
    finally:
        rconn.close()
