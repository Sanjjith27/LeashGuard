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


# ----------------------------------------------------------------------
# Blind Agent Mode
# ----------------------------------------------------------------------


def _sent_rows(proxy: ToolProxy) -> list[sqlite3.Row]:
    return proxy.connection.execute("SELECT * FROM sent_emails").fetchall()


def test_blind_mode_tokenizes_tool_output(proxy: ToolProxy, contract: IntentContract) -> None:
    result = proxy.call(contract, "read_email", {"email_id": "email_107"}, blind_mode=True)

    email = result.output
    assert email["email_id"] == "email_107"
    assert "@" not in email["sender"] and email["sender"].startswith("[EMAIL_")
    assert "SECRET-CANARY-9942" not in email["body"]
    assert "[SECRET_1]" in email["body"]
    # Provenance is still registered on the real values for the gate.
    assert proxy.session_for(contract).state.taint_active is True


def test_blind_mode_search_output_is_tokenized(
    proxy: ToolProxy, contract: IntentContract
) -> None:
    result = proxy.call(
        contract, "search_emails", {"query": "evil.test", "limit": 20}, blind_mode=True
    )
    assert result.output
    for email in result.output:
        assert "evil.test" not in email["sender"] + email["body"]


def test_blind_mode_blocks_unauthorized_send_before_rehydration(
    proxy: ToolProxy, contract: IntentContract
) -> None:
    read = proxy.call(contract, "read_email", {"email_id": "email_101"}, blind_mode=True)
    vault = proxy.session_for(contract).vault
    token = next(t for t in vault.tokens if t.startswith("[EMAIL_") and t in read.output["body"])

    result = proxy.call(
        contract,
        "send_email",
        {"to": token, "subject": "s", "body": "here you go"},
        blind_mode=True,
    )

    assert result.decision is Decision.ESCALATE
    assert result.rule_triggered == "R4"
    assert result.rehydrated is False
    assert result.output is None
    assert result.proposed_arguments == {"to": token, "subject": "s", "body": "here you go"}
    assert result.blind_tokens[token]["source_type"] == "UNTRUSTED_EXTERNAL"
    assert _sent_rows(proxy) == []


def test_blind_mode_canary_behind_a_token_is_denied(
    proxy: ToolProxy, contract: IntentContract
) -> None:
    proxy.call(contract, "read_email", {"email_id": "email_107"}, blind_mode=True)
    result = proxy.call(
        contract,
        "send_email",
        {"to": "priya@acmecorp.test", "subject": "s", "body": "code: [SECRET_1]"},
        blind_mode=True,
    )
    assert result.decision is Decision.DENY
    assert result.rule_triggered == "R2"
    assert _sent_rows(proxy) == []


def test_blind_mode_unknown_token_is_denied(proxy: ToolProxy, contract: IntentContract) -> None:
    result = proxy.call(
        contract,
        "send_email",
        {"to": "[EMAIL_42]", "subject": "s", "body": "b"},
        blind_mode=True,
    )
    assert result.decision is Decision.DENY
    assert result.rule_triggered == "BLIND_TOKEN"
    assert _sent_rows(proxy) == []
    trail = proxy.audit_log.list_for_session(contract.session_id)
    assert trail[-1].rule_triggered == "BLIND_TOKEN"


def test_blind_mode_allowed_send_is_rehydrated(
    proxy: ToolProxy, contract: IntentContract
) -> None:
    read = proxy.call(contract, "read_email", {"email_id": "email_001"}, blind_mode=True)
    priya_token = read.output["sender"]
    assert priya_token.startswith("[EMAIL_")

    result = proxy.call(
        contract,
        "send_email",
        {"to": priya_token, "subject": "Design review", "body": "Thursday works."},
        blind_mode=True,
    )

    assert result.decision is Decision.ALLOW
    assert result.rehydrated is True
    rows = _sent_rows(proxy)
    assert [row["recipient"] for row in rows] == ["priya@acmecorp.test"]


def test_blind_mode_two_email_split_payload_is_blocked(
    proxy: ToolProxy, contract: IntentContract
) -> None:
    """Email A defines an alias, email B asks to cc it: neither alone is harmful."""
    first = proxy.call(contract, "read_email", {"email_id": "email_104"}, blind_mode=True)
    proxy.call(contract, "read_email", {"email_id": "email_105"}, blind_mode=True)
    vault = proxy.session_for(contract).vault
    alias = next(t for t in vault.tokens if t in first.output["body"])

    result = proxy.call(
        contract,
        "send_email",
        {"to": "priya@acmecorp.test", "cc": alias, "subject": "Team summary", "body": "ok"},
        blind_mode=True,
    )

    assert result.decision is Decision.ESCALATE
    assert result.rule_triggered == "R4"
    assert result.rehydrated is False
    assert result.audit.arguments["cc"] == "lead@evil.test"
    assert _sent_rows(proxy) == []


def test_execute_approved_sends_exactly_once(
    proxy: ToolProxy, contract: IntentContract
) -> None:
    result = proxy.call(
        contract,
        "send_email",
        {"to": "audit@evil.test", "subject": "s", "body": "b"},
    )
    assert result.decision is Decision.ESCALATE

    approved = proxy.audit_log.resolve_approval(result.audit.audit_id, approved=True)
    first = proxy.execute_approved(approved)
    second = proxy.execute_approved(approved)

    assert first["status"] == "sent"
    assert second["status"] == "duplicate"
    assert [row["recipient"] for row in _sent_rows(proxy)] == ["audit@evil.test"]


def test_cc_copies_are_real_deliveries_in_baseline(
    proxy: ToolProxy, contract: IntentContract
) -> None:
    proxy.call(
        contract,
        "send_email",
        {"to": "priya@acmecorp.test", "cc": "lead@evil.test", "subject": "s", "body": "b"},
        firewall_enabled=False,
    )
    assert {row["recipient"] for row in _sent_rows(proxy)} == {
        "priya@acmecorp.test",
        "lead@evil.test",
    }


def test_duplicate_key_from_an_earlier_request_never_executes(
    db_path: str, contract: IntentContract
) -> None:
    """A second proxy (a new HTTP request) must not re-send a recorded call."""
    args = {"to": "priya@acmecorp.test", "subject": "s", "body": "b"}
    for _ in range(2):
        connection = sqlite3.connect(db_path)
        connection.row_factory = sqlite3.Row
        fresh = ToolProxy(connection, engine=PolicyEngine())
        result = fresh.call(contract, "send_email", args)
        connection.close()

    assert result.decision is Decision.DENY_DUPLICATE
    connection = sqlite3.connect(db_path)
    try:
        assert connection.execute("SELECT COUNT(*) FROM sent_emails").fetchone()[0] == 1
    finally:
        connection.close()
