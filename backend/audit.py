"""Immutable SQLite audit log.

Every intercepted tool call produces exactly one row. The audit trail drives the
Attack Trail visualisation, the HITL approval queue and the benchmark exports.
Rows are append-only; updates and deletes are rejected by the API surface.
"""

from __future__ import annotations

import sqlite3

from backend.schemas import ToolCallAudit

AUDIT_DDL = """
CREATE TABLE IF NOT EXISTS audit_log (
    audit_id         TEXT PRIMARY KEY,
    session_id       TEXT NOT NULL,
    idempotency_key  TEXT UNIQUE NOT NULL,
    tool_name        TEXT NOT NULL,
    arguments_json   TEXT NOT NULL,
    taint_active     INTEGER NOT NULL,
    decision         TEXT NOT NULL,  -- ALLOW | ESCALATE | DENY | DENY_DUPLICATE
    rule_triggered   TEXT NOT NULL,
    origin_email_id  TEXT,
    latency_ms       REAL NOT NULL,
    created_at       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_session ON audit_log (session_id, created_at);
"""


class AuditLog:
    """Append-only writer and reader for ``audit_log``."""

    def __init__(self, connection: sqlite3.Connection) -> None:
        self.connection = connection
        self.connection.executescript(AUDIT_DDL)

    def record(self, entry: ToolCallAudit) -> None:
        """Persist one audit record.

        TODO(Member 1): insert the row, converting ``arguments`` to canonical
        JSON and ``taint_active`` to an integer.
        """
        raise NotImplementedError("audit persistence is implemented by Member 1")

    def list_for_session(self, session_id: str) -> list[ToolCallAudit]:
        """Return the ordered audit trail for a session."""
        raise NotImplementedError("audit queries are implemented by Member 1")
