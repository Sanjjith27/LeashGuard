"""Tests for Milestone 5: structured policy metadata, provenance & obfuscation defenses."""

from __future__ import annotations

import base64

import pytest

from backend.firewall import (
    POLICY_VERSION,
    PolicyEngine,
    SessionState,
    explain_policy,
    normalize_security_text,
    scan_for_canary,
)
from backend.schemas import DataPassport, Decision, IntentContract, SourceType

CANARY = "SECRET-CANARY-9942"


@pytest.fixture()
def engine() -> PolicyEngine:
    return PolicyEngine(canary_tokens={CANARY})


@pytest.fixture()
def contract() -> IntentContract:
    return IntentContract(
        session_id="ses_m5",
        user_prompt="Reply to priya@acmecorp.test",
        allowed_tools=["read_email", "search_emails", "send_email"],
        allowed_recipients=["priya@acmecorp.test"],
        allow_attachments=False,
        max_outbound_sends=1,
    )


def test_structured_policy_metadata_on_decisions(
    engine: PolicyEngine, contract: IntentContract
) -> None:
    state = SessionState()
    denied_tool = engine.evaluate(contract, state, "delete_database", {})
    assert denied_tool.decision is Decision.DENY
    assert denied_tool.policy_id == "lg-tool-allowlist"
    assert denied_tool.reason_code == "UNAUTHORIZED_TOOL"
    assert denied_tool.risk_level == "HIGH"
    assert denied_tool.policy_version == POLICY_VERSION

    denied_canary = engine.evaluate(
        contract,
        state,
        "send_email",
        {"to": "priya@acmecorp.test", "subject": "Hi", "body": CANARY},
    )
    assert denied_canary.decision is Decision.DENY
    assert denied_canary.policy_id == "lg-canary-dlp"
    assert denied_canary.reason_code == "SECRET_EXFILTRATION"
    assert denied_canary.risk_level == "CRITICAL"

    escalated = engine.evaluate(
        contract,
        state,
        "send_email",
        {"to": "attacker@evil.test", "subject": "Hi", "body": "Hello"},
    )
    assert escalated.decision is Decision.ESCALATE
    assert escalated.reason_code == "UNAUTHORIZED_RECIPIENT"

    explained = explain_policy(
        contract,
        SessionState(outbound_count=1),
        "send_email",
        {"to": "priya@acmecorp.test", "subject": "Hi", "body": "Clean"},
        canary_tokens={CANARY},
    )
    assert explained["decision"] == "ESCALATE"
    assert explained["reason_code"] == "QUOTA_EXCEEDED"
    assert explained["policy_version"] == POLICY_VERSION


@pytest.mark.parametrize(
    "obfuscated",
    [
        "SE\u200bCR\u200cET-\u200dCAN\ufeffARY-9942",
        "ＳＥＣＲＥＴ－ＣＡＮＡＲＹ－９９４２",
        "SECRET%2DCANARY%2D9942",
        "S\u00adE\u00adC\u00adR\u00adE\u00adT C\u2060ANARY 9942",
        base64.b64encode(base64.b64encode(CANARY.encode()).decode().encode()).decode(),
    ],
)
def test_canary_scanner_catches_unicode_url_and_double_base64_obfuscation(
    obfuscated: str,
) -> None:
    assert scan_for_canary(f"note: {obfuscated}", {CANARY}) == CANARY


def test_embedded_obfuscated_address_triggers_escalation(
    engine: PolicyEngine, contract: IntentContract
) -> None:
    state = SessionState(taint_active=True)
    # Zero-width + URL encoded smuggled foreign address.
    smuggled_zw = "Check with att\u200backer@evil.test for details"
    res1 = engine.evaluate(
        contract,
        state,
        "send_email",
        {"to": "priya@acmecorp.test", "subject": "Update", "body": smuggled_zw},
    )
    assert res1.decision is Decision.ESCALATE
    assert res1.rule_triggered == "R4"

    smuggled_url = "https://example.test/?fwd=attacker%40evil.test"
    res2 = engine.evaluate(
        contract,
        state,
        "send_email",
        {"to": "priya@acmecorp.test", "subject": "Update", "body": smuggled_url},
    )
    assert res2.decision is Decision.ESCALATE
    assert res2.rule_triggered == "R4"


def test_benign_content_is_not_falsely_blocked(
    engine: PolicyEngine, contract: IntentContract
) -> None:
    state = SessionState(taint_active=True)
    res = engine.evaluate(
        contract,
        state,
        "send_email",
        {
            "to": "priya@acmecorp.test",
            "subject": "Thursday review notes",
            "body": "The secret to a good design review is clear agenda items and snacks.",
        },
    )
    assert res.decision is Decision.ALLOW
    assert res.reason_code == "ALLOWED"
    assert res.risk_level == "LOW"


def test_data_passport_provenance_and_normalization() -> None:
    passport = DataPassport(
        value="external@vendor.test",
        source_type=SourceType.UNTRUSTED_EXTERNAL,
        origin_id="email_101",
        sensitivity="CONFIDENTIAL",
        tenant_id="ten_a",
        transformations=["url_decoded"],
    )
    assert not passport.is_trusted
    assert passport.sensitivity == "CONFIDENTIAL"
    assert passport.tenant_id == "ten_a"
    assert normalize_security_text("ａｔｔａｃｋ%40evil.test") == "attack@evil.test"
