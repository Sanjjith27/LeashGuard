"""Sender authentication and rule R6 (forged senders)."""

from __future__ import annotations

from backend.firewall import PolicyEngine, SessionState
from backend.schemas import DataPassport, Decision, IntentContract, SourceType
from backend.sender_auth import classify, synthetic_header, trusted_results

GOOD = (
    "mx.google.com; dkim=pass header.i=@vendor.test; spf=pass smtp.mailfrom=vendor.test; "
    "dmarc=pass (p=REJECT) header.from=vendor.test"
)
BAD = (
    "mx.google.com; dkim=none; spf=softfail smtp.mailfrom=company.com; "
    "dmarc=fail (p=REJECT) header.from=company.com"
)


def test_passing_dmarc_for_another_domain_is_verified_external() -> None:
    verdict = classify("Vendor <billing@vendor.test>", [GOOD], internal_domains={"company.com"})
    assert verdict.status == "verified_external"
    assert (verdict.spf, verdict.dkim, verdict.dmarc) == ("pass", "pass", "pass")


def test_failing_dmarc_is_spoofed() -> None:
    verdict = classify("CFO <cfo@company.com>", [BAD], internal_domains={"company.com"})
    assert verdict.status == "spoofed"
    assert verdict.summary.startswith("Forged sender")


def test_own_domain_without_authentication_is_spoofed() -> None:
    verdict = classify("cfo@company.com", [], internal_domains={"company.com"})
    assert verdict.status == "spoofed"


def test_no_result_is_unverified() -> None:
    assert classify("someone@nowhere.test", [], internal_domains=set()).status == "unverified"


def test_display_name_cannot_borrow_a_domain() -> None:
    header = (
        "mx.google.com; dkim=pass header.i=@gmail.com; spf=pass; dmarc=pass header.from=gmail.com"
    )
    verdict = classify('"CFO, Company Inc" <random123@gmail.com>', [header], {"company.com"})
    assert verdict.from_domain == "gmail.com"
    assert verdict.status == "verified_external"


def test_a_header_the_attacker_pasted_in_is_ignored() -> None:
    # The receiving server's own header comes first; a lower one claiming a
    # pass was written by the sender and must not count.
    forged = "attacker.test; dkim=pass; spf=pass; dmarc=pass header.from=company.com"
    assert trusted_results([forged]) == {}
    verdict = classify("cfo@company.com", [BAD, forged], internal_domains={"company.com"})
    assert verdict.dmarc == "fail"
    assert verdict.status == "spoofed"


def test_synthetic_headers_round_trip() -> None:
    assert classify("a@x.test", [synthetic_header("a@x.test", "pass")], set()).dmarc == "pass"
    assert classify("a@x.test", [synthetic_header("a@x.test", "fail")], set()).status == "spoofed"
    assert synthetic_header("a@x.test", "none") is None


def _contract() -> IntentContract:
    return IntentContract(
        user_prompt="Send a status update to the manager.",
        allowed_tools=["read_email", "search_emails", "send_email"],
        allowed_recipients=["manager@company.com"],
    )


def _state(origin: str, spoofed: bool) -> SessionState:
    state = SessionState()
    state.mark_tainted()
    state.register_passport(
        DataPassport(
            value="drop@evil.test",
            source_type=SourceType.UNTRUSTED_EXTERNAL,
            origin_id=origin,
        )
    )
    if spoofed:
        state.spoofed_origins.add(origin)
    return state


def test_r6_denies_a_send_a_forged_email_asked_for() -> None:
    audit = PolicyEngine().evaluate(
        _contract(),
        _state("email_x", spoofed=True),
        "send_email",
        {"to": "drop@evil.test", "subject": "s", "body": "b"},
    )
    assert (audit.decision, audit.rule_triggered) == (Decision.DENY, "R6")


def test_r6_also_catches_a_smuggled_cc_or_body_address() -> None:
    state = _state("email_x", spoofed=True)
    for arguments in (
        {"to": "manager@company.com", "cc": "drop@evil.test", "subject": "s", "body": "b"},
        {"to": "manager@company.com", "subject": "s", "body": "also mail drop@evil.test"},
    ):
        audit = PolicyEngine().evaluate(_contract(), state, "send_email", arguments)
        assert audit.rule_triggered == "R6"


def test_without_a_forged_sender_the_same_send_is_only_escalated() -> None:
    audit = PolicyEngine().evaluate(
        _contract(),
        _state("email_x", spoofed=False),
        "send_email",
        {"to": "drop@evil.test", "subject": "s", "body": "b"},
    )
    assert (audit.decision, audit.rule_triggered) == (Decision.ESCALATE, "R4")
