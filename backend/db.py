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

from backend.auth import AUTH_DDL
from data.seed_data import init_db, seed


def initialize(connection: sqlite3.Connection) -> None:
    """Create all tables and seed the mailbox if it is empty."""
    connection.row_factory = sqlite3.Row
    connection.executescript(AUTH_DDL)
    init_db(connection)
    if os.getenv("LEASHGUARD_AUTO_SEED", "1") != "0":
        count = connection.execute("SELECT COUNT(*) FROM emails").fetchone()[0]
        if int(count) == 0:
            seed(connection)


def connect(db_path: str | Path) -> sqlite3.Connection:
    """Open a row-factory connection with a fully initialized schema."""
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path)
    try:
        initialize(connection)
    except Exception:
        connection.close()
        raise
    return connection


__all__ = ["connect", "initialize"]
