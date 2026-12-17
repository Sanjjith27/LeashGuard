"""Tests for Brevo transactional email delivery."""

from __future__ import annotations

import re

import httpx
import pytest

from backend.email import (
    BREVO_EMAIL_ENDPOINT,
    BrevoEmailSender,
    EmailConfigurationError,
    EmailDeliveryError,
)


def test_send_otp_posts_expected_brevo_payload(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, object] = {}

    def fake_post(url: str, **kwargs: object) -> httpx.Response:
        captured["url"] = url
        captured.update(kwargs)
        return httpx.Response(201, request=httpx.Request("POST", url))

    monkeypatch.setattr("backend.email.httpx.post", fake_post)
    sender = BrevoEmailSender(
        api_key="secret-key",
        sender_email="no-reply@leashguard.dev",
        sender_name="LeashGuard",
    )

    sender.send_otp("person@example.com", "123456")

    assert captured["url"] == BREVO_EMAIL_ENDPOINT
    headers = captured["headers"]
    assert isinstance(headers, dict)
    assert headers["api-key"] == "secret-key"
    payload = captured["json"]
    assert isinstance(payload, dict)
    assert payload["sender"] == {
        "name": "LeashGuard",
        "email": "no-reply@leashguard.dev",
    }
    assert payload["to"] == [{"email": "person@example.com"}]
    assert "123456" in payload["htmlContent"]
    assert "123456" in payload["textContent"]


def test_send_otp_raises_sanitized_error_for_rejected_request(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_post(url: str, **kwargs: object) -> httpx.Response:
        return httpx.Response(401, request=httpx.Request("POST", url))

    monkeypatch.setattr("backend.email.httpx.post", fake_post)
    sender = BrevoEmailSender("secret-key", "no-reply@leashguard.dev")

    with pytest.raises(EmailDeliveryError) as caught:
        sender.send_otp("person@example.com", "123456")

    assert "401" in str(caught.value)
    assert "secret-key" not in str(caught.value)
    assert "123456" not in str(caught.value)


def test_send_otp_raises_when_brevo_is_unreachable(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_post(url: str, **kwargs: object) -> httpx.Response:
        raise httpx.ConnectError("connection failed", request=httpx.Request("POST", url))

    monkeypatch.setattr("backend.email.httpx.post", fake_post)
    sender = BrevoEmailSender("secret-key", "no-reply@leashguard.dev")

    with pytest.raises(EmailDeliveryError, match="could not be reached"):
        sender.send_otp("person@example.com", "123456")


def test_from_environment_requires_api_key_and_sender_together(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("BREVO_API_KEY", "secret-key")
    monkeypatch.delenv("BREVO_SENDER_EMAIL", raising=False)

    with pytest.raises(EmailConfigurationError):
        BrevoEmailSender.from_environment()


def test_otp_code_is_never_exposed_in_email_errors() -> None:
    sender = BrevoEmailSender("secret-key", "no-reply@leashguard.dev")

    with pytest.raises(EmailDeliveryError) as caught:
        sender.send_otp("not-an-email", "123456")

    assert "123456" not in str(caught.value)
    assert re.search(r"\d{6}", str(caught.value)) is None
