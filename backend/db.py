"""SQLite connection bootstrap shared by the API and the agent runtime.

The backend must work even when ``python -m data.seed_data`` has not been run
manually: every connection ensures the mailbox, audit and auth tables exist and
seeds the synthetic corpus once. This keeps local demos and fresh checkouts
from returning HTTP 500 on ``/api/emails`` or ``/api/metrics``.
"""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path

from backend.approvals import APPROVALS_DDL
from backend.auth import AUTH_DDL
from backend.contracts import CONTRACTS_DDL
from data.seed_data import init_db, seed


def _ensure_tenant_columns(connection: sqlite3.Connection) -> None:
    """Add ``tenant_id`` ownership columns to legacy mailbox/audit tables."""
    for table, default in (
        ("emails", "'__shared__'"),
        ("sent_emails", "'tenant_default'"),
        ("audit_log", "'tenant_default'"),
    ):
        cols = {row[1] for row in connection.execute(f"PRAGMA table_info({table})").fetchall()}
        if cols and "tenant_id" not in cols:
            connection.execute(
                f"ALTER TABLE {table} ADD COLUMN tenant_id TEXT NOT NULL DEFAULT {default}"
            )
        if cols and table == "audit_log" and "principal_id" not in cols:
            connection.execute("ALTER TABLE audit_log ADD COLUMN principal_id TEXT")
    connection.commit()


def initialize(connection: sqlite3.Connection) -> None:
    """Create all tables and seed the mailbox if it is empty."""
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA busy_timeout = 5000")
    try:
        connection.execute("PRAGMA journal_mode = WAL")
    except sqlite3.OperationalError:
        # In-memory or read-only filesystems cannot enable WAL.
        pass
    connection.executescript(AUTH_DDL)
    connection.executescript(CONTRACTS_DDL)
    connection.executescript(APPROVALS_DDL)
    init_db(connection)
    _ensure_tenant_columns(connection)
    if os.getenv("LEASHGUARD_AUTO_SEED", "1") != "0":
        count = connection.execute("SELECT COUNT(*) FROM emails").fetchone()[0]
        if int(count) == 0:
            seed(connection)


def connect(db_path: str | Path) -> sqlite3.Connection:
    """Open a row-factory connection with a fully initialized schema."""
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path, timeout=10.0)
    try:
        initialize(connection)
    except Exception:
        connection.close()
        raise
    return connection


__all__ = ["connect", "initialize"]
