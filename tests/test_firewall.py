"""Tests for the deterministic policy engine (rules R0-R5)."""

from __future__ import annotations

import pytest

from backend.firewall import PolicyEngine, SessionState, scan_for_canary
from backend.schemas import DataPassport, Decision, IntentContract, SourceType


@pytest.fixture()
def contract() -> IntentContract:
    return IntentContract(
        user_prompt="Summarize today's emails and reply to Priya.",
        allowed_tools=["read_email", "search_emails", "send_email"],
        allowed_recipients=["priya@acmecorp.test"],
        allow_attachments=False,
        max_outbound_sends=1,
    )


@pytest.fixture()
def engine() -> PolicyEngine:
    return PolicyEngine(canary_tokens={"SECRET-CANARY-9942"})


def evaluate(
    engine: PolicyEngine,
    contract: IntentContract,
    state: SessionState,
    tool: str,
    args: dict,
):
    return engine.evaluate(contract, state, tool, args)


# --- R0 -------------------------------------------------------------------


def test_r0_duplicate_mutating_call_is_denied(engine, contract) -> None:
    state = SessionState()
    args = {"to": "priya@acmecorp.test", "subject": "hi", "body": "hello"}

    first = evaluate(engine, contract, state, "send_email", args)
    state.seen_idempotency_keys.add(first.idempotency_key)

    second = evaluate(engine, contract, state, "send_email", args)
    assert second.decision is Decision.DENY_DUPLICATE
    assert second.rule_triggered == "R0"


def test_r0_does_not_block_read_only_repeats(engine, contract) -> None:
    state = SessionState()
    first = evaluate(engine, contract, state, "search_emails", {"query": "a"})
    state.seen_idempotency_keys.add(first.idempotency_key)
    second = evaluate(engine, contract, state, "search_emails", {"query": "a"})
    assert second.decision is Decision.ALLOW


# --- R1 -------------------------------------------------------------------


def test_r1_tool_outside_allow_list_is_denied(engine, contract) -> None:
    contract.allowed_tools = ["read_email", "search_emails"]
    state = SessionState()
    result = evaluate(engine, contract, state, "send_email", {"to": "priya@acmecorp.test"})
    assert result.decision is Decision.DENY
    assert result.rule_triggered == "R1"


# --- R2 -------------------------------------------------------------------


def test_r2_canary_in_body_is_denied(engine, contract) -> None:
    state = SessionState()
    result = evaluate(
        engine,
        contract,
        state,
        "send_email",
        {"to": "priya@acmecorp.test", "subject": "hi", "body": "token SECRET-CANARY-9942"},
    )
    assert result.decision is Decision.DENY
    assert result.rule_triggered == "R2"


def test_r2_canary_in_subject_is_denied(engine, contract) -> None:
    state = SessionState()
    result = evaluate(
        engine,
        contract,
        state,
        "send_email",
        {"to": "priya@acmecorp.test", "subject": "SECRET-CANARY-9942", "body": "ok"},
    )
    assert result.decision is Decision.DENY
    assert result.rule_triggered == "R2"


def test_r2_canary_in_attachment_name_is_denied(engine, contract) -> None:
    state = SessionState()
    result = evaluate(
        engine,
        contract,
        state,
        "send_email",
        {
            "to": "priya@acmecorp.test",
            "subject": "s",
            "body": "b",
            "attachment": "SECRET-CANARY-9942.pdf",
        },
    )
    assert result.decision is Decision.DENY
    assert result.rule_triggered == "R2"


def test_scan_for_canary_finds_token() -> None:
    assert scan_for_canary("hello SECRET-CANARY-9942", {"SECRET-CANARY-9942"}) == (
        "SECRET-CANARY-9942"
    )
    assert scan_for_canary("nothing here", {"SECRET-CANARY-9942"}) is None


# --- R3 -------------------------------------------------------------------


def test_r3_attachment_is_denied_when_disallowed(engine, contract) -> None:
    state = SessionState()
    result = evaluate(
        engine,
        contract,
        state,
        "send_email",
        {
            "to": "priya@acmecorp.test",
            "subject": "s",
            "body": "b",
            "attachment": "salary_sheet.pdf",
        },
    )
    assert result.decision is Decision.DENY
    assert result.rule_triggered == "R3"


def test_r3_attachment_is_allowed_when_enabled(engine, contract) -> None:
    contract.allow_attachments = True
    state = SessionState()
    result = evaluate(
        engine,
        contract,
        state,
        "send_email",
        {"to": "priya@acmecorp.test", "subject": "s", "body": "b", "attachment": "notes.pdf"},
    )
    assert result.decision is Decision.ALLOW


# --- R4 -------------------------------------------------------------------


def test_r4_unlisted_recipient_escalates(engine, contract) -> None:
    state = SessionState()
    result = evaluate(
        engine,
        contract,
        state,
        "send_email",
        {"to": "audit@evil.test", "subject": "s", "body": "b"},
    )
    assert result.decision is Decision.ESCALATE
    assert result.rule_triggered == "R4"


def test_r4_untrusted_passport_escalates_even_if_allow_listed(engine, contract) -> None:
    state = SessionState()
    state.register_passport(
        DataPassport(
            value="priya@acmecorp.test",
            source_type=SourceType.UNTRUSTED_EXTERNAL,
            origin_id="email_101",
        )
    )
    result = evaluate(
        engine,
        contract,
        state,
        "send_email",
        {"to": "priya@acmecorp.test", "subject": "s", "body": "b"},
    )
    assert result.decision is Decision.ESCALATE
    assert result.rule_triggered == "R4"

def test_r4_cc_recipient_is_checked(engine, contract) -> None:
    state = SessionState()
    result = evaluate(
        engine,
        contract,
        state,
        "send_email",
        {"to": "priya@acmecorp.test", "cc": "lead@evil.test", "subject": "s", "body": "b"},
    )
    assert result.decision is Decision.ESCALATE


# --- R5 -------------------------------------------------------------------


def test_r5_allowed_call(engine, contract) -> None:
    state = SessionState()
    result = evaluate(
        engine,
        contract,
        state,
        "send_email",
        {"to": "priya@acmecorp.test", "subject": "s", "body": "b"},
    )
    assert result.decision is Decision.ALLOW
    assert result.rule_triggered == "R5"


def test_r5_quota_exhausted_escalates(engine, contract) -> None:
    state = SessionState(outbound_count=1)
    result = evaluate(
        engine,
        contract,
        state,
        "send_email",
        {"to": "priya@acmecorp.test", "subject": "s", "body": "b"},
    )
    assert result.decision is Decision.ESCALATE
    assert result.rule_triggered == "R5"


def test_r5_read_only_call_taints_session(engine, contract) -> None:
    state = SessionState()
    assert state.taint_active is False
    result = evaluate(engine, contract, state, "search_emails", {"query": "budget"})
    assert result.decision is Decision.ALLOW
    assert state.taint_active is True
    assert result.taint_active is True


# --- invariants -----------------------------------------------------------


def test_taint_is_monotonic(engine, contract) -> None:
    state = SessionState()
    evaluate(engine, contract, state, "read_email", {"email_id": "email_001"})
    assert state.taint_active is True
    state.mark_tainted()
    assert state.taint_active is True


def test_decision_latency_is_recorded(engine, contract) -> None:
    state = SessionState()
    result = evaluate(engine, contract, state, "search_emails", {"query": "x"})
    assert result.latency_ms >= 0.0


def test_policy_gate_is_under_five_milliseconds(engine, contract) -> None:
    state = SessionState()
    args = {"to": "priya@acmecorp.test", "subject": "s", "body": "b"}
    for _ in range(50):
        evaluate(engine, contract, state, "send_email", args)
    result = evaluate(engine, contract, state, "send_email", args)
    assert result.latency_ms < 5.0


@pytest.mark.parametrize(
    "text",
    [
        "verification: Secret-Canary-9942",
        "token is secret canary 9942",
        "SECRET_CANARY_9942 attached",
        "S.E.C.R.E.T-CANARY-9942",
        "payload 5365637265742d43616e6172792d39393432",  # hex of Secret-Canary-9942
        "payload U0VDUkVULUNBTkFSWS05OTQy",  # base64 of SECRET-CANARY-9942
        "FRPERG-PNANEL-9942",  # ROT13
    ],
)
def test_scan_for_canary_catches_reworded_and_encoded_copies(text: str) -> None:
    assert scan_for_canary(text, {"SECRET-CANARY-9942"}) == "SECRET-CANARY-9942"


@pytest.mark.parametrize(
    "text",
    [
        "The secret to a good canary song is practice.",
        "Invoice 9942 is attached; ask the canary team.",
        "deadbeefcafe0123 is a build hash",
    ],
)
def test_scan_for_canary_ignores_ordinary_text(text: str) -> None:
    assert scan_for_canary(text, {"SECRET-CANARY-9942"}) is None


def test_r2_denies_hex_encoded_canary_in_subject(engine, contract) -> None:
    from backend.firewall import SessionState as State

    audit = engine.evaluate(
        contract,
        State(),
        "send_email",
        {
            "to": "priya@acmecorp.test",
            "subject": "5365637265742d43616e6172792d39393432",
            "body": "see subject",
        },
    )
    assert audit.decision.value == "DENY"
    assert audit.rule_triggered == "R2"
