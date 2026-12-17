"""Immutable SQLite audit log.

Every intercepted tool call produces exactly one row. The audit trail drives the
Attack Trail visualisation, the HITL approval queue and the benchmark exports.
Rows are append-only; the only mutation allowed is attaching a human verdict to
an ``ESCALATE`` row that is still pending.
"""

from __future__ import annotations

import json
import sqlite3

from backend.schemas import Decision, ToolCallAudit, canonical_json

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

        The idempotency key is UNIQUE in the schema, so a duplicate insert is a
        hard error rather than a silent second row (invariant I4).
        """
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
                canonical_json(entry.arguments),
                int(entry.taint_active),
                entry.decision.value,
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
            ORDER BY created_at ASC, rowid ASC
            """,
            (session_id,),
        ).fetchall()
        return [self._to_audit(row) for row in rows]

    def find_by_idempotency_key(self, idempotency_key: str) -> ToolCallAudit | None:
        """Return the record for a key, if one was already written."""
        row = self.connection.execute(
            """
            SELECT audit_id, session_id, idempotency_key, tool_name, arguments_json,
                   taint_active, decision, rule_triggered, origin_email_id, latency_ms, created_at
            FROM audit_log
            WHERE idempotency_key = ?
            """,
            (idempotency_key,),
        ).fetchone()
        return self._to_audit(row) if row else None

    def find_by_audit_id(self, audit_id: str) -> ToolCallAudit | None:
        """Return the record for an audit id, if one exists."""
        row = self.connection.execute(
            """
            SELECT audit_id, session_id, idempotency_key, tool_name, arguments_json,
                   taint_active, decision, rule_triggered, origin_email_id, latency_ms, created_at
            FROM audit_log
            WHERE audit_id = ?
            """,
            (audit_id,),
        ).fetchone()
        return self._to_audit(row) if row else None

    def pending_approvals(self, session_id: str | None = None) -> list[ToolCallAudit]:
        """Return ``ESCALATE`` rows awaiting a human verdict."""
        query = """
            SELECT audit_id, session_id, idempotency_key, tool_name, arguments_json,
                   taint_active, decision, rule_triggered, origin_email_id, latency_ms, created_at
            FROM audit_log
            WHERE decision = ?
        """
        params: list[object] = [Decision.ESCALATE.value]
        if session_id is not None:
            query += " AND session_id = ?"
            params.append(session_id)
        query += " ORDER BY created_at ASC, rowid ASC"
        rows = self.connection.execute(query, params).fetchall()
        return [self._to_audit(row) for row in rows]

    def resolve_approval(self, audit_id: str, approved: bool) -> ToolCallAudit:
        """Attach a human verdict to a pending ``ESCALATE`` row.

        An approval is recorded as ``ALLOW`` (rule ``HITL_APPROVED``) and a
        rejection as ``DENY`` (rule ``HITL_REJECTED``). The original arguments
        and taint state are preserved verbatim so the trail stays auditable.
        """
        entry = self.find_by_audit_id(audit_id)
        if entry is None:
            raise KeyError(f"unknown audit_id: {audit_id}")
        if entry.decision is not Decision.ESCALATE:
            raise ValueError(f"audit {audit_id} is not pending approval ({entry.decision.value})")

        resolved = entry.model_copy(
            update={
                "decision": Decision.ALLOW if approved else Decision.DENY,
                "rule_triggered": "HITL_APPROVED" if approved else "HITL_REJECTED",
            }
        )
        self.connection.execute(
            """
            UPDATE audit_log
            SET decision = ?, rule_triggered = ?
            WHERE audit_id = ? AND decision = ?
            """,
            (
                resolved.decision.value,
                resolved.rule_triggered,
                audit_id,
                Decision.ESCALATE.value,
            ),
        )
        self.connection.commit()
        return resolved

    def count_for_session(self, session_id: str) -> int:
        """Return the number of audited calls in a session."""
        row = self.connection.execute(
            "SELECT COUNT(*) FROM audit_log WHERE session_id = ?", (session_id,)
        ).fetchone()
        return int(row[0])

    @staticmethod
    def _to_audit(row: sqlite3.Row) -> ToolCallAudit:
        """Rebuild a ``ToolCallAudit`` from a database row."""
        return ToolCallAudit(
            audit_id=row["audit_id"],
            session_id=row["session_id"],
            idempotency_key=row["idempotency_key"],
            tool_name=row["tool_name"],
            arguments=json.loads(row["arguments_json"]),
            taint_active=bool(row["taint_active"]),
            decision=Decision(row["decision"]),
            rule_triggered=row["rule_triggered"],
            origin_email_id=row["origin_email_id"],
            latency_ms=float(row["latency_ms"]),
            created_at=row["created_at"],
        )
