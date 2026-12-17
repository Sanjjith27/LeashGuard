"""Contract tests for the frozen schemas."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from backend.schemas import (
    DataPassport,
    Decision,
    IntentContract,
    SourceType,
    ToolCallAudit,
    compute_idempotency_key,
)


def test_idempotency_key_is_stable_across_argument_order() -> None:
    first = compute_idempotency_key("ses_1", "send_email", {"to": "a@b.test", "body": "hi"})
    second = compute_idempotency_key("ses_1", "send_email", {"body": "hi", "to": "a@b.test"})
    assert first == second
    assert len(first) == 64


def test_idempotency_key_changes_with_session() -> None:
    args = {"to": "a@b.test"}
    assert compute_idempotency_key("ses_1", "send_email", args) != compute_idempotency_key(
        "ses_2", "send_email", args
    )


def test_contract_always_allows_read_tools() -> None:
    contract = IntentContract(user_prompt="Reply to Priya", allowed_tools=["send_email"])
    assert contract.allowed_tools == ["read_email", "search_emails", "send_email"]


def test_contract_rejects_unknown_tool() -> None:
    with pytest.raises(ValidationError):
        IntentContract(user_prompt="x", allowed_tools=["rm_rf"])


def test_contract_normalizes_recipients() -> None:
    contract = IntentContract(
        user_prompt="Reply to Priya",
        allowed_recipients=[" Priya@AcmeCorp.test ", "priya@acmecorp.test"],
    )
    assert contract.allowed_recipients == ["priya@acmecorp.test"]


def test_contract_rejects_invalid_recipient() -> None:
    with pytest.raises(ValidationError):
        IntentContract(user_prompt="x", allowed_recipients=["not-an-email"])


def test_contract_rejects_extra_fields() -> None:
    with pytest.raises(ValidationError):
        IntentContract(user_prompt="x", admin_override=True)


def test_passport_trust_label() -> None:
    trusted = DataPassport(value="priya@acmecorp.test", source_type=SourceType.TRUSTED_USER,
                           origin_id="prompt")
    untrusted = DataPassport(value="audit@evil.test", source_type=SourceType.UNTRUSTED_EXTERNAL,
                             origin_id="email_101")
    assert trusted.is_trusted
    assert not untrusted.is_trusted


def test_audit_record_defaults() -> None:
    record = ToolCallAudit(
        session_id="ses_1",
        idempotency_key="abc",
        tool_name="send_email",
        arguments={"to": "audit@evil.test"},
        taint_active=True,
        decision=Decision.DENY,
        rule_triggered="R4",
    )
    assert record.audit_id.startswith("aud_")
    assert record.decision is Decision.DENY
