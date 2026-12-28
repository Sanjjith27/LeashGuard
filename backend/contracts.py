"""Server-authorized Intent Contract persistence, integrity, and atomic consumption.

Client-supplied contracts are untrusted proposals. Trusted contracts are issued
and stored server-side, bound to ``(tenant_id, principal_id, policy_version)``,
authenticated with HMAC-SHA256 using the server secret, time-limited, revocable,
and consumed atomically against ``max_executions``.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum

from backend.schemas import IntentContract, canonical_json, new_id, utcnow

CONTRACTS_DDL = """
CREATE TABLE IF NOT EXISTS intent_contracts (
    contract_id      TEXT PRIMARY KEY,
    tenant_id        TEXT NOT NULL,
    principal_id     TEXT NOT NULL,
    session_id       TEXT UNIQUE NOT NULL,
    policy_version   TEXT NOT NULL DEFAULT 'v1',
    contract_json    TEXT NOT NULL,
    contract_hmac    TEXT NOT NULL,
    status           TEXT NOT NULL DEFAULT 'ACTIVE',
    max_executions   INTEGER NOT NULL DEFAULT 10,
    execution_count  INTEGER NOT NULL DEFAULT 0,
    created_at       TEXT NOT NULL,
    expires_at       TEXT NOT NULL,
    revoked_at       TEXT
);
CREATE INDEX IF NOT EXISTS idx_contracts_tenant ON intent_contracts (tenant_id, created_at);
"""

_EPHEMERAL_FALLBACK_KEY = secrets.token_bytes(32)


class ContractStatus(str, Enum):
    ACTIVE = "ACTIVE"
    REVOKED = "REVOKED"
    EXPIRED = "EXPIRED"
    EXHAUSTED = "EXHAUSTED"


class ContractError(RuntimeError):
    """Raised when a contract is missing, tampered, revoked, expired, or exhausted."""

    def __init__(self, reason_code: str, message: str, status_code: int = 403) -> None:
        super().__init__(message)
        self.reason_code = reason_code
        self.message = message
        self.status_code = status_code


@dataclass(frozen=True)
class StoredContract:
    contract_id: str
    tenant_id: str
    principal_id: str
    session_id: str
    policy_version: str
    contract: IntentContract
    contract_hmac: str
    status: ContractStatus
    max_executions: int
    execution_count: int
    created_at: str
    expires_at: str
    revoked_at: str | None = None

    def as_dict(self) -> dict:
        return {
            "contract_id": self.contract_id,
            "tenant_id": self.tenant_id,
            "principal_id": self.principal_id,
            "session_id": self.session_id,
            "policy_version": self.policy_version,
            "status": self.status.value,
            "max_executions": self.max_executions,
            "execution_count": self.execution_count,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "revoked_at": self.revoked_at,
            "allowed_tools": self.contract.allowed_tools,
            "allowed_recipients": self.contract.allowed_recipients,
            "allow_attachments": self.contract.allow_attachments,
            "max_outbound_sends": self.contract.max_outbound_sends,
        }


def _signing_key(explicit_key: bytes | None = None) -> bytes:
    if explicit_key is not None:
        return explicit_key
    raw = os.getenv("LEASHGUARD_APP_SECRET", "").strip()
    if raw:
        return hashlib.sha256(raw.encode("utf-8")).digest()
    return _EPHEMERAL_FALLBACK_KEY


def _compute_hmac(
    key: bytes,
    contract_id: str,
    tenant_id: str,
    principal_id: str,
    policy_version: str,
    contract_json: str,
    expires_at: str,
    max_executions: int,
) -> str:
    message = canonical_json(
        {
            "contract_id": contract_id,
            "tenant_id": tenant_id,
            "principal_id": principal_id,
            "policy_version": policy_version,
            "contract_json": contract_json,
            "expires_at": expires_at,
            "max_executions": max_executions,
        }
    )
    return hmac.new(key, message.encode("utf-8"), hashlib.sha256).hexdigest()


class ContractStore:
    """SQLite-backed store for server-issued, tamper-evident Intent Contracts."""

    def __init__(
        self,
        connection: sqlite3.Connection,
        *,
        signing_key: bytes | None = None,
    ) -> None:
        self.connection = connection
        self.connection.row_factory = sqlite3.Row
        self._key = _signing_key(signing_key)
        self.connection.executescript(CONTRACTS_DDL)
        self.connection.commit()

    def issue(
        self,
        *,
        tenant_id: str,
        principal_id: str,
        contract: IntentContract,
        ttl_minutes: int = 60,
        max_executions: int = 10,
        policy_version: str = "v1",
    ) -> StoredContract:
        """Persist and sign a new server-authorized contract."""
        contract_id = new_id("ctr")
        now = datetime.now(timezone.utc)
        created_at = now.isoformat(timespec="seconds")
        expires_at = (now + timedelta(minutes=max(1, ttl_minutes))).isoformat(timespec="seconds")
        contract_json = canonical_json(contract.model_dump(mode="json"))
        digest = _compute_hmac(
            self._key,
            contract_id,
            tenant_id,
            principal_id,
            policy_version,
            contract_json,
            expires_at,
            max_executions,
        )
        self.connection.execute(
            """INSERT INTO intent_contracts
               (contract_id, tenant_id, principal_id, session_id, policy_version,
                contract_json, contract_hmac, status, max_executions, execution_count,
                created_at, expires_at, revoked_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, 'ACTIVE', ?, 0, ?, ?, NULL)""",
            (
                contract_id,
                tenant_id,
                principal_id,
                contract.session_id,
                policy_version,
                contract_json,
                digest,
                max_executions,
                created_at,
                expires_at,
            ),
        )
        self.connection.commit()
        return StoredContract(
            contract_id=contract_id,
            tenant_id=tenant_id,
            principal_id=principal_id,
            session_id=contract.session_id,
            policy_version=policy_version,
            contract=contract,
            contract_hmac=digest,
            status=ContractStatus.ACTIVE,
            max_executions=max_executions,
            execution_count=0,
            created_at=created_at,
            expires_at=expires_at,
        )

    def get(self, contract_id: str, *, tenant_id: str) -> StoredContract:
        """Fetch a contract scoped to ``tenant_id`` and verify its HMAC integrity."""
        row = self.connection.execute(
            "SELECT * FROM intent_contracts WHERE contract_id = ? AND tenant_id = ?",
            (contract_id, tenant_id),
        ).fetchone()
        if row is None:
            raise ContractError("CONTRACT_NOT_FOUND", "Contract not found.", 404)
        return self._to_stored(row, verify_signature=True)

    def consume_execution(self, contract_id: str, *, tenant_id: str) -> StoredContract:
        """Atomically consume one execution slot on an active, unexpired contract."""
        # Verify integrity, ownership, status, and expiration first.
        stored = self.get(contract_id, tenant_id=tenant_id)
        if stored.status is ContractStatus.REVOKED:
            raise ContractError("CONTRACT_REVOKED", "Contract has been revoked.", 403)
        now = datetime.now(timezone.utc)
        expires = datetime.fromisoformat(stored.expires_at)
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=timezone.utc)
        if expires <= now:
            self.connection.execute(
                "UPDATE intent_contracts SET status = 'EXPIRED' "
                "WHERE contract_id = ? AND tenant_id = ? AND status = 'ACTIVE'",
                (contract_id, tenant_id),
            )
            self.connection.commit()
            raise ContractError("CONTRACT_EXPIRED", "Contract has expired.", 403)

        now_iso = now.isoformat(timespec="seconds")
        cursor = self.connection.execute(
            """UPDATE intent_contracts
               SET execution_count = execution_count + 1,
                   status = CASE
                       WHEN execution_count + 1 >= max_executions THEN 'EXHAUSTED'
                       ELSE status
                   END
               WHERE contract_id = ?
                 AND tenant_id = ?
                 AND status = 'ACTIVE'
                 AND execution_count < max_executions
                 AND expires_at > ?""",
            (contract_id, tenant_id, now_iso),
        )
        self.connection.commit()
        if cursor.rowcount != 1:
            raise ContractError(
                "CONTRACT_EXHAUSTED",
                "Contract execution limit reached or contract is no longer active.",
                409,
            )
        return self.get(contract_id, tenant_id=tenant_id)

    def revoke(self, contract_id: str, *, tenant_id: str) -> StoredContract:
        """Revoke an active contract belonging to ``tenant_id``."""
        cursor = self.connection.execute(
            """UPDATE intent_contracts
               SET status = 'REVOKED', revoked_at = ?
               WHERE contract_id = ? AND tenant_id = ? AND status != 'REVOKED'""",
            (utcnow(), contract_id, tenant_id),
        )
        self.connection.commit()
        if cursor.rowcount != 1:
            row = self.connection.execute(
                "SELECT 1 FROM intent_contracts WHERE contract_id = ? AND tenant_id = ?",
                (contract_id, tenant_id),
            ).fetchone()
            if row is None:
                raise ContractError("CONTRACT_NOT_FOUND", "Contract not found.", 404)
            raise ContractError("CONTRACT_ALREADY_REVOKED", "Contract is already revoked.", 409)
        return self.get(contract_id, tenant_id=tenant_id)

    def list_for_tenant(self, tenant_id: str, *, limit: int = 100) -> list[dict]:
        """List recent contracts owned by ``tenant_id``."""
        rows = self.connection.execute(
            """SELECT * FROM intent_contracts
               WHERE tenant_id = ?
               ORDER BY created_at DESC, rowid DESC
               LIMIT ?""",
            (tenant_id, max(1, min(limit, 500))),
        ).fetchall()
        return [self._to_stored(row, verify_signature=False).as_dict() for row in rows]

    def _to_stored(self, row: sqlite3.Row, *, verify_signature: bool) -> StoredContract:
        expected = _compute_hmac(
            self._key,
            row["contract_id"],
            row["tenant_id"],
            row["principal_id"],
            row["policy_version"],
            row["contract_json"],
            row["expires_at"],
            int(row["max_executions"]),
        )
        if verify_signature and not hmac.compare_digest(expected, row["contract_hmac"]):
            raise ContractError(
                "CONTRACT_TAMPERED",
                "Intent Contract integrity check failed.",
                403,
            )
        contract = IntentContract.model_validate(json.loads(row["contract_json"]))
        return StoredContract(
            contract_id=row["contract_id"],
            tenant_id=row["tenant_id"],
            principal_id=row["principal_id"],
            session_id=row["session_id"],
            policy_version=row["policy_version"],
            contract=contract,
            contract_hmac=row["contract_hmac"],
            status=ContractStatus(row["status"]),
            max_executions=int(row["max_executions"]),
            execution_count=int(row["execution_count"]),
            created_at=row["created_at"],
            expires_at=row["expires_at"],
            revoked_at=row["revoked_at"],
        )


__all__ = [
    "CONTRACTS_DDL",
    "ContractError",
    "ContractStatus",
    "ContractStore",
    "StoredContract",
]
