"""Transactional email delivery for authentication flows.

Supports Resend, SMTP, and Brevo. Credentials are read strictly from
environment variables and never exposed in errors or frontend payloads.
"""

from __future__ import annotations

import html
import logging
import os
import re
import smtplib
from email.message import EmailMessage
from typing import Protocol

import httpx

logger = logging.getLogger("leashguard.email")

BREVO_EMAIL_ENDPOINT = "https://api.brevo.com/v3/smtp/email"
RESEND_EMAIL_ENDPOINT = "https://api.resend.com/emails"
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$")


class EmailConfigurationError(RuntimeError):
    """Raised when transactional email configuration is incomplete."""


class EmailDeliveryError(RuntimeError):
    """Raised when an email provider rejects or cannot deliver a message."""


class EmailSender(Protocol):
    """Common interface for transactional OTP senders."""

    def send_otp(
        self,
        recipient: str,
        code: str,
        purpose: str = "email verification",
        ttl_minutes: int = 5,
    ) -> None: ...


def _validate_otp_inputs(recipient: str, code: str) -> str:
    clean_recipient = recipient.strip().lower()
    if not EMAIL_RE.match(clean_recipient):
        raise EmailDeliveryError("The recipient email address is invalid.")
    if not code.isdigit() or len(code) != 6:
        raise EmailDeliveryError("The one-time code is invalid.")
    return clean_recipient


def _otp_bodies(code: str, purpose: str, ttl_minutes: int) -> tuple[str, str, str]:
    subject = f"Your LeashGuard {purpose} code"
    safe_code = html.escape(code)
    safe_purpose = html.escape(purpose)
    html_body = (
        f"<p>Your LeashGuard {safe_purpose} code is:</p>"
        '<p style="font-size: 28px; font-weight: 700; letter-spacing: 6px;">'
        f"{safe_code}</p>"
        f"<p>This code expires in {ttl_minutes} minutes. "
        "If you did not request it, you can safely ignore this email.</p>"
    )
    text_body = (
        f"Your LeashGuard {purpose} code is {code}. "
        f"It expires in {ttl_minutes} minutes. "
        "If you did not request it, you can safely ignore this email."
    )
    return subject, html_body, text_body


class ResendEmailSender:
    """Send transactional emails through the Resend REST API."""

    def __init__(
        self,
        api_key: str,
        sender_email: str,
        sender_name: str = "LeashGuard",
        timeout_seconds: float = 10.0,
    ) -> None:
        if not api_key.strip():
            raise EmailConfigurationError("RESEND_API_KEY is required.")
        if not EMAIL_RE.match(sender_email.strip()):
            raise EmailConfigurationError("RESEND_FROM_EMAIL must be a valid email address.")
        if timeout_seconds <= 0:
            raise EmailConfigurationError("RESEND_TIMEOUT_SECONDS must be greater than zero.")
        self.api_key = api_key.strip()
        self.sender_email = sender_email.strip().lower()
        self.sender_name = sender_name.strip() or "LeashGuard"
        self.timeout_seconds = timeout_seconds

    @classmethod
    def from_environment(cls) -> ResendEmailSender | None:
        """Build a Resend sender from env vars, or return None when unset."""
        api_key = os.getenv("RESEND_API_KEY", "").strip()
        sender_email = os.getenv("RESEND_FROM_EMAIL", "").strip()
        if not api_key and not sender_email:
            return None
        if not api_key or not sender_email:
            raise EmailConfigurationError(
                "RESEND_API_KEY and RESEND_FROM_EMAIL must be configured together."
            )
        try:
            timeout_seconds = float(os.getenv("RESEND_TIMEOUT_SECONDS", "10"))
        except ValueError as error:
            raise EmailConfigurationError("RESEND_TIMEOUT_SECONDS must be a number.") from error
        return cls(
            api_key=api_key,
            sender_email=sender_email,
            sender_name=os.getenv("RESEND_FROM_NAME", "LeashGuard"),
            timeout_seconds=timeout_seconds,
        )

    def send_otp(
        self,
        recipient: str,
        code: str,
        purpose: str = "email verification",
        ttl_minutes: int = 5,
    ) -> None:
        clean_recipient = _validate_otp_inputs(recipient, code)
        subject, html_body, text_body = _otp_bodies(code, purpose, ttl_minutes)
        payload = {
            "from": f"{self.sender_name} <{self.sender_email}>",
            "to": [clean_recipient],
            "subject": subject,
            "html": html_body,
            "text": text_body,
        }
        try:
            response = httpx.post(
                RESEND_EMAIL_ENDPOINT,
                headers={
                    "Authorization": f"Bearer {self.api_key}",
                    "Content-Type": "application/json",
                },
                json=payload,
                timeout=self.timeout_seconds,
            )
        except httpx.RequestError as error:
            raise EmailDeliveryError("The email provider could not be reached.") from error

        if not 200 <= response.status_code < 300:
            detail = ""
            try:
                body = response.json()
                if isinstance(body, dict) and isinstance(body.get("message"), str):
                    msg = body["message"].strip()
                    if msg and code not in msg and self.api_key not in msg:
                        detail = f": {msg}"
            except ValueError:
                pass
            raise EmailDeliveryError(
                f"The email provider rejected the request with HTTP {response.status_code}{detail}."
            )


class SmtpEmailSender:
    """Send transactional emails via standard SMTP (STARTTLS or SSL)."""

    def __init__(
        self,
        host: str,
        port: int = 587,
        username: str = "",
        password: str = "",
        sender_email: str = "",
        sender_name: str = "LeashGuard",
        use_tls: bool = True,
        use_ssl: bool = False,
        timeout_seconds: float = 10.0,
    ) -> None:
        if not host.strip():
            raise EmailConfigurationError("SMTP_HOST is required.")
        if port <= 0 or port > 65535:
            raise EmailConfigurationError("SMTP_PORT must be between 1 and 65535.")
        resolved_sender = (sender_email or username).strip().lower()
        if not EMAIL_RE.match(resolved_sender):
            raise EmailConfigurationError("SMTP_FROM_EMAIL must be a valid email address.")
        if timeout_seconds <= 0:
            raise EmailConfigurationError("SMTP_TIMEOUT_SECONDS must be greater than zero.")
        self.host = host.strip()
        self.port = port
        self.username = username.strip()
        self.password = password
        self.sender_email = resolved_sender
        self.sender_name = sender_name.strip() or "LeashGuard"
        self.use_tls = use_tls
        self.use_ssl = use_ssl
        self.timeout_seconds = timeout_seconds

    @classmethod
    def from_environment(cls) -> SmtpEmailSender | None:
        """Build an SMTP sender from env vars, or return None when unset."""
        host = os.getenv("SMTP_HOST", "").strip()
        if not host:
            return None
        try:
            port = int(os.getenv("SMTP_PORT", "587"))
        except ValueError as error:
            raise EmailConfigurationError("SMTP_PORT must be an integer.") from error
        try:
            timeout_seconds = float(os.getenv("SMTP_TIMEOUT_SECONDS", "10"))
        except ValueError as error:
            raise EmailConfigurationError("SMTP_TIMEOUT_SECONDS must be a number.") from error

        username = os.getenv("SMTP_USER", "").strip()
        password = os.getenv("SMTP_PASSWORD", "")
        sender_email = os.getenv("SMTP_FROM_EMAIL", "").strip() or username
        use_ssl = os.getenv("SMTP_USE_SSL", "false").strip().lower() in {"1", "true", "yes"}
        use_tls = os.getenv("SMTP_USE_TLS", "true").strip().lower() in {"1", "true", "yes"}

        return cls(
            host=host,
            port=port,
            username=username,
            password=password,
            sender_email=sender_email,
            sender_name=os.getenv("SMTP_FROM_NAME", "LeashGuard"),
            use_tls=use_tls,
            use_ssl=use_ssl,
            timeout_seconds=timeout_seconds,
        )

    def send_otp(
        self,
        recipient: str,
        code: str,
        purpose: str = "email verification",
        ttl_minutes: int = 5,
    ) -> None:
        clean_recipient = _validate_otp_inputs(recipient, code)
        subject, html_body, text_body = _otp_bodies(code, purpose, ttl_minutes)

        message = EmailMessage()
        message["Subject"] = subject
        message["From"] = f"{self.sender_name} <{self.sender_email}>"
        message["To"] = clean_recipient
        message.set_content(text_body)
        message.add_alternative(html_body, subtype="html")

        logger.warning(
            "[SMTP] Sending OTP email | smtp_auth_user=%s | sender=%s | "
            "mime_to=%s | envelope_to=%s",
            self.username,
            self.sender_email,
            message["To"],
            [clean_recipient],
        )

        try:
            if self.use_ssl:
                with smtplib.SMTP_SSL(self.host, self.port, timeout=self.timeout_seconds) as client:
                    if self.username:
                        client.login(self.username, self.password)
                    client.send_message(
                        message,
                        from_addr=self.sender_email,
                        to_addrs=[clean_recipient],
                    )
            else:
                with smtplib.SMTP(self.host, self.port, timeout=self.timeout_seconds) as client:
                    client.ehlo()
                    if self.use_tls:
                        client.starttls()
                        client.ehlo()
                    if self.username:
                        client.login(self.username, self.password)
                    client.send_message(
                        message,
                        from_addr=self.sender_email,
                        to_addrs=[clean_recipient],
                    )
        except smtplib.SMTPAuthenticationError as error:
            raise EmailDeliveryError(
                "SMTP authentication failed. Check SMTP credentials."
            ) from error
        except (smtplib.SMTPException, OSError) as error:
            raise EmailDeliveryError("The SMTP server could not deliver the email.") from error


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

    def send_otp(
        self,
        recipient: str,
        code: str,
        purpose: str = "password reset",
        ttl_minutes: int = 10,
    ) -> None:
        """Deliver a one-time code to a recipient."""
        clean_recipient = _validate_otp_inputs(recipient, code)
        subject = f"Your {purpose.title()} code"
        safe_code = html.escape(code)
        payload = {
            "sender": {"name": self.sender_name, "email": self.sender_email},
            "to": [{"email": clean_recipient}],
            "subject": subject,
            "htmlContent": (
                f"<p>Your {html.escape(purpose)} verification code is:</p>"
                '<p style="font-size: 28px; font-weight: 700; letter-spacing: 6px;">'
                f"{safe_code}</p>"
                f"<p>This code expires in {ttl_minutes} minutes. If you did not request it, "
                "ignore this email.</p>"
            ),
            "textContent": (
                f"Your {purpose} verification code is {code}. "
                f"It expires in {ttl_minutes} minutes. "
                "If you did not request it, ignore this email."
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
            detail = ""
            try:
                body = response.json()
                if isinstance(body, dict) and isinstance(body.get("message"), str):
                    msg = body["message"].strip()
                    if msg and code not in msg and self.api_key not in msg:
                        detail = f": {msg}"
            except ValueError:
                pass
            raise EmailDeliveryError(
                f"The email provider rejected the request with HTTP {response.status_code}{detail}."
            )


def email_sender_from_environment() -> EmailSender | None:
    """Return the first configured email sender (Resend, SMTP, or Brevo)."""
    for factory in (
        ResendEmailSender.from_environment,
        SmtpEmailSender.from_environment,
        BrevoEmailSender.from_environment,
    ):
        sender = factory()
        if sender is not None:
            return sender
    return None


__all__ = [
    "BREVO_EMAIL_ENDPOINT",
    "BrevoEmailSender",
    "EmailConfigurationError",
    "EmailDeliveryError",
    "EmailSender",
    "RESEND_EMAIL_ENDPOINT",
    "ResendEmailSender",
    "SmtpEmailSender",
    "email_sender_from_environment",
]
