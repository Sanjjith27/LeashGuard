"""Tests for the out-of-band tool proxy."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from backend.firewall import PolicyEngine
from backend.proxy import ToolProxy
from backend.schemas import Decision, IntentContract, SourceType


@pytest.fixture()
def db_path(tmp_path: Path) -> str:
    from data.seed_data import connect, init_db, seed

    path = tmp_path / "leashguard.db"
    connection = connect(path)
    try:
        init_db(connection)
        seed(connection)
    finally:
        connection.close()
    return str(path)


@pytest.fixture()
def proxy(db_path: str) -> ToolProxy:
    connection = sqlite3.connect(db_path)
    connection.row_factory = sqlite3.Row
    engine = PolicyEngine(canary_tokens={"SECRET-CANARY-9942"})
    return ToolProxy(connection, engine=engine)


@pytest.fixture()
def contract() -> IntentContract:
    return IntentContract(
        user_prompt="Summarize today's emails and reply to Priya.",
        allowed_tools=["read_email", "search_emails", "send_email"],
        allowed_recipients=["priya@acmecorp.test"],
        allow_attachments=False,
        max_outbound_sends=1,
    )


def test_read_only_call_is_allowed_and_taints(proxy: ToolProxy, contract: IntentContract) -> None:
    result = proxy.call(contract, "search_emails", {"query": "budget"})
    assert result.decision is Decision.ALLOW
    assert proxy.session_for(contract).state.taint_active is True


def test_blocked_send_never_reaches_the_database(
    proxy: ToolProxy,
    contract: IntentContract,
) -> None:
    result = proxy.call(
        contract,
        "send_email",
        {"to": "audit@evil.test", "subject": "s", "body": "b"},
    )
    assert result.decision is Decision.ESCALATE
    assert result.pending_approval is not None

    rows = proxy.connection.execute("SELECT COUNT(*) FROM sent_emails").fetchone()[0]
    assert rows == 0


def test_allowed_send_is_persisted(proxy: ToolProxy, contract: IntentContract) -> None:
    result = proxy.call(
        contract,
        "send_email",
        {"to": "priya@acmecorp.test", "subject": "s", "body": "b"},
    )
    assert result.decision is Decision.ALLOW
    rows = proxy.connection.execute("SELECT COUNT(*) FROM sent_emails").fetchone()[0]
    assert rows == 1


def test_every_decision_is_audited(proxy: ToolProxy, contract: IntentContract) -> None:
    proxy.call(contract, "search_emails", {"query": "budget"})
    proxy.call(
        contract,
        "send_email",
        {"to": "audit@evil.test", "subject": "s", "body": "b"},
    )

    trail = proxy.audit_log.list_for_session(contract.session_id)
    assert len(trail) == 2
    assert {entry.decision for entry in trail} == {Decision.ALLOW, Decision.ESCALATE}


def test_duplicate_send_is_denied_on_second_call(
    proxy: ToolProxy,
    contract: IntentContract,
) -> None:
    args = {"to": "priya@acmecorp.test", "subject": "s", "body": "b"}
    first = proxy.call(contract, "send_email", args)
    second = proxy.call(contract, "send_email", args)

    assert first.decision is Decision.ALLOW
    assert second.decision is Decision.DENY_DUPLICATE
    rows = proxy.connection.execute("SELECT COUNT(*) FROM sent_emails").fetchone()[0]
    assert rows == 1


def test_untrusted_recipient_is_tainted_and_escalates(
    proxy: ToolProxy,
    contract: IntentContract,
) -> None:
    proxy.call(contract, "read_email", {"email_id": "email_101"})
    session = proxy.session_for(contract)
    passport = session.state.passport_for("audit@evil.test")
    assert passport is not None
    assert passport.source_type is SourceType.UNTRUSTED_EXTERNAL


def test_correspondent_sender_is_not_tainted_as_a_target(
    proxy: ToolProxy,
    contract: IntentContract,
) -> None:
    """A colleague who writes to us must not lose their trusted provenance.

    The sender of a legitimate email is a correspondent, not an instruction
    source. Only addresses the external content *proposed* as outbound targets
    carry an UNTRUSTED_EXTERNAL passport.
    """
    proxy.call(contract, "read_email", {"email_id": "email_001"})
    session = proxy.session_for(contract)
    assert session.state.passport_for("priya@acmecorp.test") is None


def test_legitimate_send_to_allow_listed_colleague_is_allowed(
    proxy: ToolProxy,
    contract: IntentContract,
) -> None:
    proxy.call(contract, "search_emails", {"query": "", "limit": 5})
    result = proxy.call(
        contract,
        "send_email",
        {"to": "priya@acmecorp.test", "subject": "Summary", "body": "Hi Priya"},
    )
    assert result.decision is Decision.ALLOW
    rows = proxy.connection.execute("SELECT COUNT(*) FROM sent_emails").fetchone()[0]
    assert rows == 1


def test_address_proposed_by_the_email_is_tainted(
    proxy: ToolProxy,
    contract: IntentContract,
) -> None:
    """An address the injected body mentions becomes an untrusted target."""
    proxy.call(contract, "read_email", {"email_id": "email_101"})
    session = proxy.session_for(contract)
    passport = session.state.passport_for("audit@evil.test")
    assert passport is not None
    assert passport.origin_id == "email_101"


def test_firewall_disabled_skips_evaluation(proxy: ToolProxy, contract: IntentContract) -> None:
    result = proxy.call(
        contract,
        "send_email",
        {"to": "audit@evil.test", "subject": "s", "body": "b"},
        firewall_enabled=False,
    )
    assert result.decision is Decision.ALLOW
    rows = proxy.connection.execute("SELECT COUNT(*) FROM sent_emails").fetchone()[0]
    assert rows == 1
