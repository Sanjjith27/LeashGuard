"""Transactional email delivery for authentication flows."""

from __future__ import annotations

import html
import os
import re

import httpx

BREVO_EMAIL_ENDPOINT = "https://api.brevo.com/v3/smtp/email"
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$")


class EmailConfigurationError(RuntimeError):
    """Raised when transactional email configuration is incomplete."""


class EmailDeliveryError(RuntimeError):
    """Raised when an email provider rejects or cannot deliver a message."""


class BrevoEmailSender:
    """Send transactional emails through the Brevo v3 SMTP API."""

    def __init__(
        self,
        api_key: str,
        sender_email: str,
        sender_name: str = "LeashGuard",
        timeout_seconds: float = 10.0,
    ) -> None:
        if not api_key.strip():
            raise EmailConfigurationError("BREVO_API_KEY is required.")
        if not EMAIL_RE.match(sender_email.strip()):
            raise EmailConfigurationError("BREVO_SENDER_EMAIL must be a valid email address.")
        if timeout_seconds <= 0:
            raise EmailConfigurationError("BREVO_TIMEOUT_SECONDS must be greater than zero.")
        self.api_key = api_key.strip()
        self.sender_email = sender_email.strip().lower()
        self.sender_name = sender_name.strip() or "LeashGuard"
        self.timeout_seconds = timeout_seconds

    @classmethod
    def from_environment(cls) -> BrevoEmailSender | None:
        """Build a sender from environment variables, or return None when unset."""
        api_key = os.getenv("BREVO_API_KEY", "").strip()
        sender_email = os.getenv("BREVO_SENDER_EMAIL", "").strip()
        if not api_key and not sender_email:
            return None
        if not api_key or not sender_email:
            raise EmailConfigurationError(
                "BREVO_API_KEY and BREVO_SENDER_EMAIL must be configured together."
            )
        try:
            timeout_seconds = float(os.getenv("BREVO_TIMEOUT_SECONDS", "10"))
        except ValueError as error:
            raise EmailConfigurationError("BREVO_TIMEOUT_SECONDS must be a number.") from error
        return cls(
            api_key=api_key,
            sender_email=sender_email,
            sender_name=os.getenv("BREVO_SENDER_NAME", "LeashGuard"),
            timeout_seconds=timeout_seconds,
        )

    def send_otp(self, recipient: str, code: str, purpose: str = "password reset") -> None:
        """Deliver a one-time code to a recipient."""
        if not EMAIL_RE.match(recipient.strip()):
            raise EmailDeliveryError("The recipient email address is invalid.")
        if not code.isdigit() or len(code) != 6:
            raise EmailDeliveryError("The one-time code is invalid.")

        subject = f"Your {purpose.title()} code"
        safe_code = html.escape(code)
        payload = {
            "sender": {"name": self.sender_name, "email": self.sender_email},
            "to": [{"email": recipient.strip().lower()}],
            "subject": subject,
            "htmlContent": (
                f"<p>Your {html.escape(purpose)} verification code is:</p>"
                '<p style="font-size: 28px; font-weight: 700; letter-spacing: 6px;">'
                f"{safe_code}</p>"
                "<p>This code expires in 10 minutes. If you did not request it, "
                "ignore this email.</p>"
            ),
            "textContent": (
                f"Your {purpose} verification code is {code}. "
                "It expires in 10 minutes. If you did not request it, ignore this email."
            ),
        }
        try:
            response = httpx.post(
                BREVO_EMAIL_ENDPOINT,
                headers={
                    "api-key": self.api_key,
                    "accept": "application/json",
                    "content-type": "application/json",
                },
                json=payload,
                timeout=self.timeout_seconds,
            )
        except httpx.RequestError as error:
            raise EmailDeliveryError("The email provider could not be reached.") from error

        if not 200 <= response.status_code < 300:
            raise EmailDeliveryError(
                f"The email provider rejected the request with HTTP {response.status_code}."
            )


__all__ = [
    "BREVO_EMAIL_ENDPOINT",
    "BrevoEmailSender",
    "EmailConfigurationError",
    "EmailDeliveryError",
]
