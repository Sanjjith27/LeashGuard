"""Versioned database migrations, health checks, and online backup/restore helpers.

Provides deterministic forward-only migrations for SQLite local development and
accompanying PostgreSQL DDL under ``backend/migrations_pg/`` for production
deployments using ``DATABASE_URL``.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Callable
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path

from backend.approvals import APPROVALS_DDL
from backend.auth import AUTH_DDL
from backend.contracts import CONTRACTS_DDL
from backend.schemas import utcnow
from data.seed_data import SCHEMA as MAILBOX_DDL

MIGRATIONS_TABLE_DDL = """
CREATE TABLE IF NOT EXISTS schema_migrations (
    version     INTEGER PRIMARY KEY,
    name        TEXT NOT NULL,
    applied_at  TEXT NOT NULL
);
"""


@dataclass(frozen=True)
class Migration:
    version: int
    name: str
    apply: Callable[[sqlite3.Connection], None]


def _add_column_if_missing(
    conn: sqlite3.Connection, table: str, column: str, definition: str
) -> None:
    cols = {row[1] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}
    if cols and column not in cols:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")


def _m001_initial_core(conn: sqlite3.Connection) -> None:
    conn.executescript(AUTH_DDL)
    conn.executescript(MAILBOX_DDL)
    _add_column_if_missing(conn, "emails", "auth_results", "TEXT")
    _add_column_if_missing(conn, "emails", "tenant_id", "TEXT NOT NULL DEFAULT '__shared__'")
    _add_column_if_missing(
        conn, "sent_emails", "tenant_id", "TEXT NOT NULL DEFAULT 'tenant_default'"
    )
    _add_column_if_missing(conn, "audit_log", "tenant_id", "TEXT NOT NULL DEFAULT 'tenant_default'")
    _add_column_if_missing(conn, "audit_log", "principal_id", "TEXT")


def _m002_contracts_and_approvals(conn: sqlite3.Connection) -> None:
    conn.executescript(CONTRACTS_DDL)
    conn.executescript(APPROVALS_DDL)


def _m003_indexes_and_audit_chain(conn: sqlite3.Connection) -> None:
    _add_column_if_missing(conn, "audit_log", "seq", "INTEGER")
    _add_column_if_missing(conn, "audit_log", "prev_hash", "TEXT")
    _add_column_if_missing(conn, "audit_log", "entry_hash", "TEXT")
    conn.executescript(
        """
        CREATE INDEX IF NOT EXISTS idx_audit_tenant_created
            ON audit_log (tenant_id, created_at);
        CREATE INDEX IF NOT EXISTS idx_sent_tenant_session
            ON sent_emails (tenant_id, session_id);
        CREATE INDEX IF NOT EXISTS idx_emails_tenant
            ON emails (tenant_id, is_attack);
        CREATE UNIQUE INDEX IF NOT EXISTS idx_auth_sessions_session_id
            ON auth_sessions (session_id)
            WHERE session_id IS NOT NULL;
        """
    )


MIGRATIONS: tuple[Migration, ...] = (
    Migration(1, "initial_core_and_tenant_columns", _m001_initial_core),
    Migration(2, "contracts_and_approvals", _m002_contracts_and_approvals),
    Migration(3, "indexes_and_audit_hash_chain", _m003_indexes_and_audit_chain),
)


def current_version(conn: sqlite3.Connection) -> int:
    """Return the highest applied migration version, or 0 for an unmigrated DB."""
    conn.executescript(MIGRATIONS_TABLE_DDL)
    row = conn.execute("SELECT COALESCE(MAX(version), 0) FROM schema_migrations").fetchone()
    return int(row[0] or 0)


def apply_migrations(conn: sqlite3.Connection) -> list[int]:
    """Apply all pending migrations inside explicit transactions."""
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.executescript(MIGRATIONS_TABLE_DDL)
    applied_rows = conn.execute("SELECT version FROM schema_migrations").fetchall()
    applied_set = {int(row[0]) for row in applied_rows}

    newly_applied: list[int] = []
    for migration in MIGRATIONS:
        if migration.version in applied_set:
            continue
        migration.apply(conn)
        conn.execute(
            "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)",
            (migration.version, migration.name, utcnow()),
        )
        conn.commit()
        newly_applied.append(migration.version)
    return newly_applied


def backup_sqlite(source_path: str | Path, destination_path: str | Path) -> Path:
    """Perform a consistent online backup using SQLite's backup API (WAL-safe)."""
    src = Path(source_path)
    dst = Path(destination_path)
    dst.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(src)) as src_conn, closing(sqlite3.connect(dst)) as dst_conn:
        src_conn.backup(dst_conn)
    return dst


def restore_sqlite(backup_path: str | Path, target_path: str | Path) -> Path:
    """Restore a SQLite backup file onto ``target_path`` using the backup API."""
    src = Path(backup_path)
    dst = Path(target_path)
    if not src.exists():
        raise FileNotFoundError(f"Backup file not found: {src}")
    dst.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(src)) as src_conn, closing(sqlite3.connect(dst)) as dst_conn:
        src_conn.backup(dst_conn)
    return dst


def database_health(conn: sqlite3.Connection) -> dict[str, object]:
    """Return lightweight database health and migration version metadata."""
    conn.execute("SELECT 1").fetchone()
    return {
        "status": "ok",
        "dialect": "sqlite",
        "schema_version": current_version(conn),
        "latest_version": MIGRATIONS[-1].version,
    }


__all__ = [
    "MIGRATIONS",
    "Migration",
    "apply_migrations",
    "backup_sqlite",
    "current_version",
    "database_health",
    "restore_sqlite",
]
