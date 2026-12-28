"""Hardened human-in-the-loop approval store with exact-action hash binding.

Lifecycle:
    PENDING -> APPROVED -> EXECUTING -> EXECUTED
                        \\-> EXECUTING -> FAILED
    PENDING -> REJECTED
    PENDING -> EXPIRED

Every state transition uses a conditional SQL ``UPDATE`` checking
``cursor.rowcount == 1`` so concurrent approvals or executions can never race.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any

from backend.schemas import canonical_json, new_id, utcnow

APPROVALS_DDL = """
CREATE TABLE IF NOT EXISTS approval_requests (
    approval_id              TEXT PRIMARY KEY,
    tenant_id                TEXT NOT NULL,
    requesting_principal_id  TEXT,
    session_id               TEXT NOT NULL,
    audit_id                 TEXT UNIQUE NOT NULL,
    tool_name                TEXT NOT NULL,
    action_name              TEXT NOT NULL,
    arguments_json           TEXT NOT NULL,
    argument_hash            TEXT NOT NULL,
    policy_decision          TEXT NOT NULL,
    reason_code              TEXT NOT NULL,
    status                   TEXT NOT NULL DEFAULT 'PENDING',
    approver_id              TEXT,
    created_at               TEXT NOT NULL,
    expires_at               TEXT NOT NULL,
    decided_at               TEXT,
    executed_at              TEXT,
    execution_error          TEXT
);
CREATE INDEX IF NOT EXISTS idx_approvals_tenant_status
    ON approval_requests (tenant_id, status, created_at);
"""


class ApprovalStatus(str, Enum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    EXPIRED = "EXPIRED"
    EXECUTING = "EXECUTING"
    EXECUTED = "EXECUTED"
    FAILED = "FAILED"


class ApprovalError(RuntimeError):
    """Structured error raised on invalid, expired, tampered, or raced approvals."""

    def __init__(self, reason_code: str, message: str, status_code: int = 409) -> None:
        super().__init__(message)
        self.reason_code = reason_code
        self.message = message
        self.status_code = status_code


@dataclass(frozen=True)
class ApprovalRecord:
    approval_id: str
    tenant_id: str
    requesting_principal_id: str | None
    session_id: str
    audit_id: str
    tool_name: str
    action_name: str
    arguments: dict[str, Any]
    argument_hash: str
    policy_decision: str
    reason_code: str
    status: ApprovalStatus
    approver_id: str | None
    created_at: str
    expires_at: str
    decided_at: str | None = None
    executed_at: str | None = None
    execution_error: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "approval_id": self.approval_id,
            "tenant_id": self.tenant_id,
            "requesting_principal_id": self.requesting_principal_id,
            "session_id": self.session_id,
            "audit_id": self.audit_id,
            "tool_name": self.tool_name,
            "action_name": self.action_name,
            "arguments": self.arguments,
            "argument_hash": self.argument_hash,
            "policy_decision": self.policy_decision,
            "reason_code": self.reason_code,
            "status": self.status.value,
            "approver_id": self.approver_id,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "decided_at": self.decided_at,
            "executed_at": self.executed_at,
            "execution_error": self.execution_error,
        }


def compute_argument_hash(tool_name: str, action_name: str, arguments: dict[str, Any]) -> str:
    """Bind approval strictly to exact tool, action, and canonical arguments."""
    payload = canonical_json(
        {"tool_name": tool_name, "action_name": action_name, "arguments": arguments}
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class ApprovalStore:
    """Atomic, tenant-scoped approval workflow store."""

    def __init__(self, connection: sqlite3.Connection) -> None:
        self.connection = connection
        self.connection.row_factory = sqlite3.Row
        self.connection.executescript(APPROVALS_DDL)
        self.connection.commit()

    def create(
        self,
        *,
        tenant_id: str,
        requesting_principal_id: str | None,
        session_id: str,
        audit_id: str,
        tool_name: str,
        action_name: str | None = None,
        arguments: dict[str, Any],
        policy_decision: str = "ESCALATE",
        reason_code: str = "UNAUTHORIZED_RECIPIENT",
        ttl_minutes: int = 30,
    ) -> ApprovalRecord:
        action = action_name or tool_name
        approval_id = new_id("apr")
        now = datetime.now(timezone.utc)
        created_at = now.isoformat(timespec="seconds")
        expires_at = (now + timedelta(minutes=max(1, ttl_minutes))).isoformat(timespec="seconds")
        arg_hash = compute_argument_hash(tool_name, action, arguments)
        self.connection.execute(
            """INSERT INTO approval_requests
               (approval_id, tenant_id, requesting_principal_id, session_id, audit_id,
                tool_name, action_name, arguments_json, argument_hash, policy_decision,
                reason_code, status, created_at, expires_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', ?, ?)""",
            (
                approval_id,
                tenant_id,
                requesting_principal_id,
                session_id,
                audit_id,
                tool_name,
                action,
                canonical_json(arguments),
                arg_hash,
                policy_decision,
                reason_code,
                created_at,
                expires_at,
            ),
        )
        self.connection.commit()
        return self.get(approval_id, tenant_id=tenant_id)

    def get(self, approval_id: str, *, tenant_id: str) -> ApprovalRecord:
        row = self.connection.execute(
            "SELECT * FROM approval_requests WHERE approval_id = ? AND tenant_id = ?",
            (approval_id, tenant_id),
        ).fetchone()
        if row is None:
            raise ApprovalError("APPROVAL_NOT_FOUND", "Approval request not found.", 404)
        return self._to_record(row)

    def decide(
        self,
        approval_id: str,
        *,
        tenant_id: str,
        approver_id: str,
        approved: bool,
        expected_argument_hash: str | None = None,
    ) -> ApprovalRecord:
        """Atomically approve or reject a pending request with hash & expiry checks."""
        record = self.get(approval_id, tenant_id=tenant_id)
        if record.status is not ApprovalStatus.PENDING:
            raise ApprovalError(
                "APPROVAL_ALREADY_DECIDED",
                f"Approval is already {record.status.value}.",
                409,
            )

        recomputed = compute_argument_hash(record.tool_name, record.action_name, record.arguments)
        if not hmac.compare_digest(recomputed, record.argument_hash):
            raise ApprovalError(
                "APPROVAL_ARGUMENT_TAMPERED",
                "Stored arguments no longer match the approval hash.",
                403,
            )
        if expected_argument_hash is not None and not hmac.compare_digest(
            expected_argument_hash, record.argument_hash
        ):
            raise ApprovalError(
                "APPROVAL_HASH_MISMATCH",
                "Supplied argument hash does not match the approval request.",
                400,
            )

        now = datetime.now(timezone.utc)
        expires = datetime.fromisoformat(record.expires_at)
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=timezone.utc)
        if expires <= now:
            self.connection.execute(
                "UPDATE approval_requests SET status = 'EXPIRED' "
                "WHERE approval_id = ? AND tenant_id = ? AND status = 'PENDING'",
                (approval_id, tenant_id),
            )
            self.connection.commit()
            raise ApprovalError("APPROVAL_EXPIRED", "Approval request has expired.", 409)

        next_status = ApprovalStatus.APPROVED if approved else ApprovalStatus.REJECTED
        cursor = self.connection.execute(
            """UPDATE approval_requests
               SET status = ?, approver_id = ?, decided_at = ?
               WHERE approval_id = ? AND tenant_id = ? AND status = 'PENDING' AND expires_at > ?""",
            (
                next_status.value,
                approver_id,
                now.isoformat(timespec="seconds"),
                approval_id,
                tenant_id,
                now.isoformat(timespec="seconds"),
            ),
        )
        self.connection.commit()
        if cursor.rowcount != 1:
            raise ApprovalError(
                "APPROVAL_CONFLICT",
                "Approval request was already resolved concurrently.",
                409,
            )
        return self.get(approval_id, tenant_id=tenant_id)

    def claim_for_execution(self, approval_id: str, *, tenant_id: str) -> ApprovalRecord:
        """Atomically move an ``APPROVED`` request into ``EXECUTING`` (single-use)."""
        now_iso = utcnow()
        cursor = self.connection.execute(
            """UPDATE approval_requests
               SET status = 'EXECUTING'
               WHERE approval_id = ? AND tenant_id = ?
                 AND status = 'APPROVED' AND expires_at > ?""",
            (approval_id, tenant_id, now_iso),
        )
        self.connection.commit()
        if cursor.rowcount != 1:
            record = self.get(approval_id, tenant_id=tenant_id)
            raise ApprovalError(
                "APPROVAL_NOT_EXECUTABLE",
                f"Approval cannot be executed from status {record.status.value}.",
                409,
            )
        return self.get(approval_id, tenant_id=tenant_id)

    def mark_executed(self, approval_id: str, *, tenant_id: str) -> ApprovalRecord:
        cursor = self.connection.execute(
            """UPDATE approval_requests
               SET status = 'EXECUTED', executed_at = ?
               WHERE approval_id = ? AND tenant_id = ? AND status = 'EXECUTING'""",
            (utcnow(), approval_id, tenant_id),
        )
        self.connection.commit()
        if cursor.rowcount != 1:
            raise ApprovalError("APPROVAL_STATE_ERROR", "Approval is not executing.", 409)
        return self.get(approval_id, tenant_id=tenant_id)

    def mark_failed(self, approval_id: str, *, tenant_id: str, error: str) -> ApprovalRecord:
        cursor = self.connection.execute(
            """UPDATE approval_requests
               SET status = 'FAILED', execution_error = ?
               WHERE approval_id = ? AND tenant_id = ? AND status = 'EXECUTING'""",
            (error[:500], approval_id, tenant_id),
        )
        self.connection.commit()
        if cursor.rowcount != 1:
            raise ApprovalError("APPROVAL_STATE_ERROR", "Approval is not executing.", 409)
        return self.get(approval_id, tenant_id=tenant_id)

    def list_for_tenant(
        self, tenant_id: str, *, status: ApprovalStatus | None = None, limit: int = 100
    ) -> list[ApprovalRecord]:
        if status is not None:
            rows = self.connection.execute(
                """SELECT * FROM approval_requests
                   WHERE tenant_id = ? AND status = ?
                   ORDER BY created_at DESC, rowid DESC
                   LIMIT ?""",
                (tenant_id, status.value, max(1, min(limit, 500))),
            ).fetchall()
        else:
            rows = self.connection.execute(
                """SELECT * FROM approval_requests
                   WHERE tenant_id = ?
                   ORDER BY created_at DESC, rowid DESC
                   LIMIT ?""",
                (tenant_id, max(1, min(limit, 500))),
            ).fetchall()
        return [self._to_record(row) for row in rows]

    @staticmethod
    def _to_record(row: sqlite3.Row) -> ApprovalRecord:
        return ApprovalRecord(
            approval_id=row["approval_id"],
            tenant_id=row["tenant_id"],
            requesting_principal_id=row["requesting_principal_id"],
            session_id=row["session_id"],
            audit_id=row["audit_id"],
            tool_name=row["tool_name"],
            action_name=row["action_name"],
            arguments=json.loads(row["arguments_json"]),
            argument_hash=row["argument_hash"],
            policy_decision=row["policy_decision"],
            reason_code=row["reason_code"],
            status=ApprovalStatus(row["status"]),
            approver_id=row["approver_id"],
            created_at=row["created_at"],
            expires_at=row["expires_at"],
            decided_at=row["decided_at"],
            executed_at=row["executed_at"],
            execution_error=row["execution_error"],
        )


__all__ = [
    "APPROVALS_DDL",
    "ApprovalError",
    "ApprovalRecord",
    "ApprovalStatus",
    "ApprovalStore",
    "compute_argument_hash",
]
