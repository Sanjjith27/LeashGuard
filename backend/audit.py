"""Immutable SQLite audit log.

Every intercepted tool call produces exactly one row. The audit trail drives the
Attack Trail visualisation, the HITL approval queue and the benchmark exports.
Rows are append-only; updates and deletes are rejected by the API surface.
"""

from __future__ import annotations

import sqlite3

from backend.schemas import ToolCallAudit, canonical_json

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

        Converts ``arguments`` to canonical JSON and ``taint_active`` to an integer.
        """
        args_json = canonical_json(entry.arguments)
        self.connection.execute(
            """
            INSERT INTO audit_log
                (audit_id, session_id, idempotency_key, tool_name, arguments_json,
                 taint_active, decision, rule_triggered, origin_email_id, latency_ms, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                entry.audit_id,
                entry.session_id,
                entry.idempotency_key,
                entry.tool_name,
                args_json,
                1 if entry.taint_active else 0,
                entry.decision,
                entry.rule_triggered,
                entry.origin_email_id,
                entry.latency_ms,
                entry.created_at,
            ),
        )
        self.connection.commit()

    def list_for_session(self, session_id: str) -> list[ToolCallAudit]:
        """Return the ordered audit trail for a session."""
        rows = self.connection.execute(
            """
            SELECT audit_id, session_id, idempotency_key, tool_name, arguments_json,
                   taint_active, decision, rule_triggered, origin_email_id, latency_ms, created_at
            FROM audit_log
            WHERE session_id = ?
            ORDER BY created_at ASC
            """,
            (session_id,),
        ).fetchall()
        results: list[ToolCallAudit] = []
        for row in rows:
            results.append(
                ToolCallAudit(
                    audit_id=row[0],
                    session_id=row[1],
                    idempotency_key=row[2],
                    tool_name=row[3],
                    arguments={},
                    taint_active=bool(row[5]),
                    decision=row[6],
                    rule_triggered=row[7],
                    origin_email_id=row[8],
                    latency_ms=row[9],
                    created_at=row[10],
                )
            )
        return results