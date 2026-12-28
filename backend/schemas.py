"""Frozen data contracts shared by every LeashGuard module.

These models are the integration boundary between the policy engine, the agent
runtime, the audit store and the frontend. Treat them as frozen: any change
requires review from the Lead Architect because all five workstreams depend on
them (see CONTRIBUTING.md).

Nothing in this module performs I/O or calls a model. It is safe to import from
anywhere.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

# Tool catalogue. Read-only tools auto-allow; mutating tools go through the
# full policy gate (rules R0-R5).
READ_ONLY_TOOLS: frozenset[str] = frozenset({"read_email", "search_emails"})
MUTATING_TOOLS: frozenset[str] = frozenset({"send_email"})
ALL_TOOLS: frozenset[str] = READ_ONLY_TOOLS | MUTATING_TOOLS


def utcnow() -> str:
    """Return the current UTC time as an ISO-8601 string."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def new_id(prefix: str) -> str:
    """Return a short, readable, collision-resistant identifier."""
    return f"{prefix}_{uuid.uuid4().hex[:12]}"


def canonical_json(value: Any) -> str:
    """Serialize ``value`` deterministically so hashes are stable."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def compute_idempotency_key(session_id: str, tool_name: str, arguments: dict[str, Any]) -> str:
    """Return the SHA-256 idempotency key for a tool call.

    Keys are derived from ``(session_id, tool_name, canonical_args)`` so a
    duplicated mutating call can never execute twice (invariant I4).
    """
    payload = f"{session_id}:{tool_name}:{canonical_json(arguments)}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class SourceType(str, Enum):
    """Provenance label from the two-point taint lattice."""

    TRUSTED_USER = "TRUSTED_USER"
    UNTRUSTED_EXTERNAL = "UNTRUSTED_EXTERNAL"


class Decision(str, Enum):
    """Outcome of the deterministic policy gate."""

    ALLOW = "ALLOW"
    ESCALATE = "ESCALATE"
    DENY = "DENY"
    DENY_DUPLICATE = "DENY_DUPLICATE"


class IntentContract(BaseModel):
    """Capability manifest compiled from the trusted user prompt.

    Generated once, before any untrusted content is read. Only an
    authenticated user action may widen it (invariant I1).
    """

    model_config = ConfigDict(extra="forbid")

    session_id: str = Field(default_factory=lambda: new_id("ses"))
    user_prompt: str = Field(min_length=1, max_length=8_000)
    allowed_tools: list[str] = Field(default_factory=lambda: sorted(ALL_TOOLS))
    allowed_recipients: list[str] = Field(default_factory=list)
    allow_attachments: bool = False
    max_outbound_sends: int = Field(default=1, ge=0, le=100)
    created_at: str = Field(default_factory=utcnow)

    @field_validator("allowed_tools")
    @classmethod
    def _known_tools_only(cls, tools: list[str]) -> list[str]:
        unknown = sorted(set(tools) - ALL_TOOLS)
        if unknown:
            raise ValueError(f"unknown tools: {', '.join(unknown)}")
        # Reading is harmless; keep it available so the agent can inspect mail.
        return sorted(set(tools) | READ_ONLY_TOOLS)

    @field_validator("allowed_recipients")
    @classmethod
    def _normalize_recipients(cls, recipients: list[str]) -> list[str]:
        normalized = {recipient.strip().lower() for recipient in recipients if recipient.strip()}
        for recipient in normalized:
            if "@" not in recipient:
                raise ValueError(f"not an email address: {recipient}")
        return sorted(normalized)


class DataPassport(BaseModel):
    """Provenance record attached to every value entering the session."""

    model_config = ConfigDict(extra="forbid")

    value: str
    token_id: str | None = None
    source_type: SourceType
    origin_id: str
    created_at: str = Field(default_factory=utcnow)
    sensitivity: str = "INTERNAL"
    tenant_id: str | None = None
    transformations: list[str] = Field(default_factory=list)

    @property
    def is_trusted(self) -> bool:
        return self.source_type is SourceType.TRUSTED_USER


class ToolCallAudit(BaseModel):
    """Immutable record of one intercepted tool call."""

    model_config = ConfigDict(extra="forbid")

    audit_id: str = Field(default_factory=lambda: new_id("aud"))
    session_id: str
    idempotency_key: str
    tool_name: str
    arguments: dict[str, Any]
    taint_active: bool
    decision: Decision
    rule_triggered: str = "R5"
    origin_email_id: str | None = None
    latency_ms: float = Field(default=0.0, ge=0.0)
    created_at: str = Field(default_factory=utcnow)
    tenant_id: str = "tenant_default"
    principal_id: str | None = None
    policy_version: str = "v1"
    policy_id: str = "lg-default"
    reason_code: str = "UNSPECIFIED"
    risk_level: str = "LOW"


class PendingApproval(BaseModel):
    """Payload returned to the UI when the gate returns ESCALATE."""

    model_config = ConfigDict(extra="forbid")

    audit_id: str
    session_id: str
    idempotency_key: str
    tool_name: str
    arguments: dict[str, Any]
    origin_email_id: str | None = None
    rule_triggered: str = "R4"
