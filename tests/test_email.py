"""Tests for Brevo transactional email delivery."""

from __future__ import annotations

import re

import httpx
import pytest

from backend.email import (
    BREVO_EMAIL_ENDPOINT,
    RESEND_EMAIL_ENDPOINT,
    BrevoEmailSender,
    EmailConfigurationError,
    EmailDeliveryError,
    ResendEmailSender,
    SmtpEmailSender,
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


def test_resend_sender_posts_expected_payload(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, object] = {}

    def fake_post(url: str, **kwargs: object) -> httpx.Response:
        captured["url"] = url
        captured.update(kwargs)
        return httpx.Response(200, request=httpx.Request("POST", url))

    monkeypatch.setattr("backend.email.httpx.post", fake_post)
    sender = ResendEmailSender(api_key="re_test_123", sender_email="auth@leashguard.dev")
    sender.send_otp("user@example.com", "654321")

    assert captured["url"] == RESEND_EMAIL_ENDPOINT
    headers = captured["headers"]
    assert isinstance(headers, dict)
    assert headers["Authorization"] == "Bearer re_test_123"
    payload = captured["json"]
    assert isinstance(payload, dict)
    assert payload["to"] == ["user@example.com"]
    assert "654321" in str(payload["html"])
    assert "654321" in str(payload["text"])


def test_smtp_sender_sends_message_via_starttls(monkeypatch: pytest.MonkeyPatch) -> None:
    sent_messages: list[object] = []

    class FakeSmtp:
        def __init__(self, host: str, port: int, timeout: float = 10.0) -> None:
            self.host = host
            self.port = port
            self.tls_started = False
            self.logged_in = False

        def __enter__(self) -> FakeSmtp:
            return self

        def __exit__(self, *args: object) -> None:
            return None

        def ehlo(self) -> None:
            return None

        def starttls(self) -> None:
            self.tls_started = True

        def login(self, user: str, password: str) -> None:
            self.logged_in = True

        def send_message(
            self,
            msg: object,
            from_addr: str | None = None,
            to_addrs: list[str] | None = None,
        ) -> None:
            sent_messages.append((msg, from_addr, to_addrs))

    monkeypatch.setattr("backend.email.smtplib.SMTP", FakeSmtp)
    sender = SmtpEmailSender(
        host="smtp.gmail.com",
        port=587,
        username="mailer@gmail.com",
        password="app-password",
        sender_email="mailer@gmail.com",
    )
    sender.send_otp("alice@example.com", "789012")
    sender.send_otp("bob@company.test", "654321")

    assert len(sent_messages) == 2
    msg1, from1, to1 = sent_messages[0]
    msg2, from2, to2 = sent_messages[1]
    assert from1 == "mailer@gmail.com"
    assert to1 == ["alice@example.com"]
    assert msg1["To"] == "alice@example.com"  # type: ignore[index]
    assert "789012" in str(msg1)

    assert from2 == "mailer@gmail.com"
    assert to2 == ["bob@company.test"]
    assert msg2["To"] == "bob@company.test"  # type: ignore[index]
    assert "654321" in str(msg2)
