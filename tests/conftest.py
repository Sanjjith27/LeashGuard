"""Shared test configuration."""

from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _offline_llm(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep every test offline, even when a developer has a real ``.env``.

    ``load_dotenv`` never overrides a variable that is already set, so an empty
    ``LLM_API_KEY`` forces the deterministic compiler and scripted planner.
    """
    monkeypatch.setenv("LEASHGUARD_ENV", "test")
    monkeypatch.setenv("LLM_API_KEY", "")
    monkeypatch.setenv("GEMINI_API_KEY", "")
    # Never point tests at a developer's real Gmail.
    monkeypatch.setenv("LEASHGUARD_GMAIL_TOKEN", "")
    # Approval tests opt in to a token explicitly; an empty value (not an unset
    # one) also stops load_dotenv from pulling a developer's token back in.
    monkeypatch.setenv("LEASHGUARD_APPROVER_TOKEN", "")
    # Keep transactional email tests offline unless a test configures a provider.
    for var in (
        "RESEND_API_KEY",
        "RESEND_FROM_EMAIL",
        "SMTP_HOST",
        "BREVO_API_KEY",
        "BREVO_SENDER_EMAIL",
    ):
        monkeypatch.setenv(var, "")
    from backend.security_middleware import reset_rate_limiter

    reset_rate_limiter()
