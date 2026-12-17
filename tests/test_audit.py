"""Tests for the immutable audit log."""

from __future__ import annotations

import sqlite3

import pytest

from backend.audit import AuditLog
from backend.schemas import Decision, ToolCallAudit


@pytest.fixture()
def audit_log() -> AuditLog:
    connection = sqlite3.connect(":memory:")
    connection.row_factory = sqlite3.Row
    return AuditLog(connection)


def make_entry(**overrides) -> ToolCallAudit:
    payload = {
        "session_id": "ses_1",
        "idempotency_key": "key_1",
        "tool_name": "send_email",
        "arguments": {"to": "audit@evil.test", "body": "hello"},
        "taint_active": True,
        "decision": Decision.DENY,
        "rule_triggered": "R4",
    }
    payload.update(overrides)
    return ToolCallAudit(**payload)


def test_record_and_read_back(audit_log: AuditLog) -> None:
    entry = make_entry()
    audit_log.record(entry)

    trail = audit_log.list_for_session("ses_1")
    assert len(trail) == 1
    assert trail[0].audit_id == entry.audit_id
    assert trail[0].decision is Decision.DENY
    assert trail[0].taint_active is True
    assert trail[0].arguments == entry.arguments


def test_duplicate_idempotency_key_is_rejected(audit_log: AuditLog) -> None:
    audit_log.record(make_entry())
    with pytest.raises(sqlite3.IntegrityError):
        audit_log.record(make_entry())


def test_find_by_idempotency_key(audit_log: AuditLog) -> None:
    audit_log.record(make_entry())
    found = audit_log.find_by_idempotency_key("key_1")
    assert found is not None
    assert found.tool_name == "send_email"
    assert audit_log.find_by_idempotency_key("missing") is None


def test_pending_approvals_lists_escalations(audit_log: AuditLog) -> None:
    audit_log.record(
        make_entry(decision=Decision.ESCALATE, rule_triggered="R4", idempotency_key="k2")
    )
    audit_log.record(make_entry(decision=Decision.ALLOW, rule_triggered="R5", idempotency_key="k3"))

    pending = audit_log.pending_approvals("ses_1")
    assert len(pending) == 1
    assert pending[0].decision is Decision.ESCALATE


def test_resolve_approval_records_human_verdict(audit_log: AuditLog) -> None:
    entry = make_entry(decision=Decision.ESCALATE, rule_triggered="R4")
    audit_log.record(entry)

    resolved = audit_log.resolve_approval(entry.audit_id, approved=True)
    assert resolved.decision is Decision.ALLOW
    assert resolved.rule_triggered == "HITL_APPROVED"

    stored = audit_log.find_by_audit_id(entry.audit_id)
    assert stored is not None
    assert stored.decision is Decision.ALLOW
    assert stored.arguments == entry.arguments


def test_resolve_approval_rejection(audit_log: AuditLog) -> None:
    entry = make_entry(decision=Decision.ESCALATE, rule_triggered="R4")
    audit_log.record(entry)
    resolved = audit_log.resolve_approval(entry.audit_id, approved=False)
    assert resolved.decision is Decision.DENY
    assert resolved.rule_triggered == "HITL_REJECTED"


def test_resolve_unknown_audit_raises(audit_log: AuditLog) -> None:
    with pytest.raises(KeyError):
        audit_log.resolve_approval("aud_missing", approved=True)


def test_resolve_non_pending_raises(audit_log: AuditLog) -> None:
    entry = make_entry(decision=Decision.ALLOW, rule_triggered="R5")
    audit_log.record(entry)
    with pytest.raises(ValueError):
        audit_log.resolve_approval(entry.audit_id, approved=True)


def test_count_for_session(audit_log: AuditLog) -> None:
    audit_log.record(make_entry(idempotency_key="k1"))
    audit_log.record(make_entry(idempotency_key="k2"))
    assert audit_log.count_for_session("ses_1") == 2
    assert audit_log.count_for_session("other") == 0
