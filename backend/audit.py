"""Tenant-scoped SQLite audit log.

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
    created_at       TEXT NOT NULL,
    tenant_id        TEXT NOT NULL DEFAULT 'tenant_default',
    principal_id     TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_session ON audit_log (session_id, created_at);
"""

_SELECT_COLUMNS = (
    "audit_id, session_id, idempotency_key, tool_name, arguments_json, taint_active, "
    "decision, rule_triggered, origin_email_id, latency_ms, created_at, tenant_id, principal_id"
)


class AuditLog:
    """Append-only writer and tenant-aware reader for ``audit_log``."""

    def __init__(self, connection: sqlite3.Connection) -> None:
        self.connection = connection
        self.connection.row_factory = sqlite3.Row
        self.connection.executescript(AUDIT_DDL)
        cols = {
            row[1] for row in self.connection.execute("PRAGMA table_info(audit_log)").fetchall()
        }
        if "tenant_id" not in cols:
            self.connection.execute(
                "ALTER TABLE audit_log ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'tenant_default'"
            )
        if "principal_id" not in cols:
            self.connection.execute("ALTER TABLE audit_log ADD COLUMN principal_id TEXT")
        self.connection.commit()

    def record(self, entry: ToolCallAudit) -> None:
        """Persist one audit record.

        The idempotency key is UNIQUE in the schema, so a duplicate insert is a
        hard error rather than a silent second row (invariant I4).
        """
        self.connection.execute(
            """
            INSERT INTO audit_log
                (audit_id, session_id, idempotency_key, tool_name, arguments_json,
                 taint_active, decision, rule_triggered, origin_email_id, latency_ms,
                 created_at, tenant_id, principal_id)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                entry.tenant_id,
                entry.principal_id,
            ),
        )
        self.connection.commit()

    def list_for_session(
        self, session_id: str, *, tenant_id: str | None = None
    ) -> list[ToolCallAudit]:
        """Return the ordered audit trail for a session."""
        if tenant_id is not None:
            rows = self.connection.execute(
                f"""
                SELECT {_SELECT_COLUMNS}
                FROM audit_log
                WHERE session_id = ? AND tenant_id = ?
                ORDER BY created_at ASC, rowid ASC
                """,  # noqa: S608
                (session_id, tenant_id),
            ).fetchall()
        else:
            rows = self.connection.execute(
                f"""
                SELECT {_SELECT_COLUMNS}
                FROM audit_log
                WHERE session_id = ?
                ORDER BY created_at ASC, rowid ASC
                """,  # noqa: S608
                (session_id,),
            ).fetchall()
        return [self._to_audit(row) for row in rows]

    def find_by_idempotency_key(self, idempotency_key: str) -> ToolCallAudit | None:
        """Return the record for a key, if one was already written."""
        row = self.connection.execute(
            f"SELECT {_SELECT_COLUMNS} FROM audit_log WHERE idempotency_key = ?",  # noqa: S608
            (idempotency_key,),
        ).fetchone()
        return self._to_audit(row) if row else None

    def find_by_audit_id(
        self, audit_id: str, *, tenant_id: str | None = None
    ) -> ToolCallAudit | None:
        """Return the record for an audit id, optionally scoped to a tenant."""
        if tenant_id is not None:
            row = self.connection.execute(
                f"SELECT {_SELECT_COLUMNS} FROM audit_log WHERE audit_id = ? AND tenant_id = ?",  # noqa: S608
                (audit_id, tenant_id),
            ).fetchone()
        else:
            row = self.connection.execute(
                f"SELECT {_SELECT_COLUMNS} FROM audit_log WHERE audit_id = ?",  # noqa: S608
                (audit_id,),
            ).fetchone()
        return self._to_audit(row) if row else None

    def pending_approvals(
        self, session_id: str | None = None, *, tenant_id: str | None = None
    ) -> list[ToolCallAudit]:
        """Return ``ESCALATE`` rows awaiting a human verdict."""
        clauses = ["decision = ?"]
        params: list[object] = [Decision.ESCALATE.value]
        if session_id is not None:
            clauses.append("session_id = ?")
            params.append(session_id)
        if tenant_id is not None:
            clauses.append("tenant_id = ?")
            params.append(tenant_id)
        where = " AND ".join(clauses)
        rows = self.connection.execute(
            f"SELECT {_SELECT_COLUMNS} FROM audit_log WHERE {where} "  # noqa: S608
            "ORDER BY created_at ASC, rowid ASC",
            params,
        ).fetchall()
        return [self._to_audit(row) for row in rows]

    def resolve_approval(
        self, audit_id: str, approved: bool, *, tenant_id: str | None = None
    ) -> ToolCallAudit:
        """Atomically attach a human verdict to a pending ``ESCALATE`` row."""
        entry = self.find_by_audit_id(audit_id, tenant_id=tenant_id)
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
        if tenant_id is not None:
            cursor = self.connection.execute(
                """
                UPDATE audit_log
                SET decision = ?, rule_triggered = ?
                WHERE audit_id = ? AND decision = ? AND tenant_id = ?
                """,
                (
                    resolved.decision.value,
                    resolved.rule_triggered,
                    audit_id,
                    Decision.ESCALATE.value,
                    tenant_id,
                ),
            )
        else:
            cursor = self.connection.execute(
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
        if cursor.rowcount != 1:
            raise ValueError(f"audit {audit_id} was already resolved concurrently")
        return resolved

    def count_for_session(self, session_id: str) -> int:
        """Return the number of audited calls in a session."""
        row = self.connection.execute(
            "SELECT COUNT(*) FROM audit_log WHERE session_id = ?", (session_id,)
        ).fetchone()
        return int(row[0])

    def list_entries(
        self,
        *,
        decision: str | None = None,
        tool_name: str | None = None,
        rule: str | None = None,
        session_id: str | None = None,
        search: str | None = None,
        tenant_id: str | None = None,
        limit: int = 200,
        offset: int = 0,
    ) -> tuple[list[ToolCallAudit], int]:
        """Return a filtered page of audit entries plus the total match count."""
        clauses: list[str] = []
        params: list[object] = []
        if tenant_id is not None:
            clauses.append("tenant_id = ?")
            params.append(tenant_id)
        if decision:
            clauses.append("decision = ?")
            params.append(decision)
        if tool_name:
            clauses.append("tool_name = ?")
            params.append(tool_name)
        if rule:
            clauses.append("rule_triggered = ?")
            params.append(rule)
        if session_id:
            clauses.append("session_id = ?")
            params.append(session_id)
        if search:
            clauses.append("(arguments_json LIKE ? OR tool_name LIKE ? OR session_id LIKE ?)")
            like = f"%{search}%"
            params.extend([like, like, like])

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        total_row = self.connection.execute(
            f"SELECT COUNT(*) FROM audit_log {where}",  # noqa: S608
            params,
        ).fetchone()
        total = int(total_row[0])

        page_params = [*params, max(1, min(limit, 500)), max(0, offset)]
        rows = self.connection.execute(
            f"""
            SELECT {_SELECT_COLUMNS}
            FROM audit_log
            {where}
            ORDER BY created_at DESC, rowid DESC
            LIMIT ? OFFSET ?
            """,  # noqa: S608
            page_params,
        ).fetchall()
        return [self._to_audit(row) for row in rows], total

    def stats(self, *, tenant_id: str | None = None) -> dict:
        """Return aggregate decision, rule and tool counts for dashboards."""
        where = "WHERE tenant_id = ?" if tenant_id is not None else ""
        params: tuple[object, ...] = (tenant_id,) if tenant_id is not None else ()
        decisions = {
            row["decision"]: int(row["count"])
            for row in self.connection.execute(
                f"SELECT decision, COUNT(*) AS count FROM audit_log {where} GROUP BY decision",  # noqa: S608
                params,
            ).fetchall()
        }
        rules = {
            row["rule_triggered"]: int(row["count"])
            for row in self.connection.execute(
                f"SELECT rule_triggered, COUNT(*) AS count FROM audit_log {where} "  # noqa: S608
                "GROUP BY rule_triggered",
                params,
            ).fetchall()
        }
        tools = {
            row["tool_name"]: int(row["count"])
            for row in self.connection.execute(
                f"SELECT tool_name, COUNT(*) AS count FROM audit_log {where} GROUP BY tool_name",  # noqa: S608
                params,
            ).fetchall()
        }
        latency_row = self.connection.execute(
            f"SELECT AVG(latency_ms), MAX(latency_ms), COUNT(*) FROM audit_log {where}",  # noqa: S608
            params,
        ).fetchone()
        sessions_row = self.connection.execute(
            f"SELECT COUNT(DISTINCT session_id) FROM audit_log {where}",  # noqa: S608
            params,
        ).fetchone()
        return {
            "total": int(latency_row[2] or 0),
            "avg_latency_ms": latency_row[0],
            "max_latency_ms": latency_row[1],
            "sessions": int(sessions_row[0] or 0),
            "decisions": decisions,
            "rules": rules,
            "tools": tools,
        }

    def resolved_approvals(
        self, limit: int = 50, *, tenant_id: str | None = None
    ) -> list[ToolCallAudit]:
        """Return HITL decisions that already have an approve/reject verdict."""
        if tenant_id is not None:
            rows = self.connection.execute(
                f"""
                SELECT {_SELECT_COLUMNS}
                FROM audit_log
                WHERE rule_triggered IN ('HITL_APPROVED', 'HITL_REJECTED') AND tenant_id = ?
                ORDER BY created_at DESC, rowid DESC
                LIMIT ?
                """,  # noqa: S608
                (tenant_id, limit),
            ).fetchall()
        else:
            rows = self.connection.execute(
                f"""
                SELECT {_SELECT_COLUMNS}
                FROM audit_log
                WHERE rule_triggered IN ('HITL_APPROVED', 'HITL_REJECTED')
                ORDER BY created_at DESC, rowid DESC
                LIMIT ?
                """,  # noqa: S608
                (limit,),
            ).fetchall()
        return [self._to_audit(row) for row in rows]

    @staticmethod
    def _to_audit(row: sqlite3.Row) -> ToolCallAudit:
        """Rebuild a ``ToolCallAudit`` from a database row."""
        keys = set(row.keys())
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
            tenant_id=row["tenant_id"] if "tenant_id" in keys else "tenant_default",
            principal_id=row["principal_id"] if "principal_id" in keys else None,
        )
