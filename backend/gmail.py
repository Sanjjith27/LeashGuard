"""Your real Gmail as the agent's mailbox: read-only plus drafts.

``GmailMailbox`` offers the same three tools as the synthetic ``MailboxTools``
(``search_emails``, ``read_email``, ``send_email``), so the firewall, the audit
log, approvals and blind mode all work unchanged. Two deliberate limits:

* **Nothing is ever sent.** ``send_email`` creates a Gmail *draft*. You see in
  Gmail exactly what the agent would have sent, and you send it yourself.
* **Every email carries a sender verdict** (``sender_auth``) built from the
  ``Authentication-Results`` header Gmail's own server added, so rule R6 can
  deny sends that a forged email asked for.

Setup (once):

1. In Google Cloud Console, enable the Gmail API, create an OAuth client of type
   "Desktop app" and download its JSON as ``data/gmail_client_secret.json``.
   A "Web application" client also works if ``http://localhost:8765/`` is one
   of its authorized redirect URIs.
2. ``pip install -r requirements-gmail.txt``
3. ``python -m backend.gmail auth`` and sign in in the browser window it opens.
   The token is written to ``data/gmail_token.json`` (git-ignored).

Paths can be changed with ``LEASHGUARD_GMAIL_CLIENT_SECRET`` and
``LEASHGUARD_GMAIL_TOKEN``; the sign-in port with ``LEASHGUARD_GMAIL_AUTH_PORT``.
"""

from __future__ import annotations

import base64
import os
import re
import sqlite3
import sys
import uuid
from datetime import datetime, timezone
from email.message import EmailMessage
from email.utils import parseaddr
from html import unescape
from pathlib import Path
from typing import Any

from backend.schemas import compute_idempotency_key
from backend.sender_auth import classify

# Read mail and create drafts. No scope that can send mail is requested.
SCOPES = [
    "https://www.googleapis.com/auth/gmail.readonly",
    "https://www.googleapis.com/auth/gmail.compose",
]

DEFAULT_CLIENT_SECRET = "data/gmail_client_secret.json"
DEFAULT_TOKEN = "data/gmail_token.json"
# The sign-in listens on one fixed port so the redirect URI can be registered.
DEFAULT_AUTH_PORT = 8765


def auth_port() -> int:
    """The local port the one-time sign-in listens on."""
    raw = os.getenv("LEASHGUARD_GMAIL_AUTH_PORT", "").strip()
    return int(raw) if raw.isdigit() else DEFAULT_AUTH_PORT


def redirect_uri() -> str:
    """The address Google sends the browser back to after sign-in."""
    return f"http://localhost:{auth_port()}/"


MAX_BODY_CHARS = 20_000

DRAFT_LEDGER_DDL = """
CREATE TABLE IF NOT EXISTS gmail_drafts (
    send_id          TEXT PRIMARY KEY,
    session_id       TEXT NOT NULL,
    idempotency_key  TEXT UNIQUE NOT NULL,
    recipient        TEXT NOT NULL,
    subject          TEXT NOT NULL,
    draft_id         TEXT,
    status           TEXT NOT NULL DEFAULT 'PENDING',
    error_message    TEXT,
    created_at       TEXT NOT NULL
);
"""


class GmailNotConfigured(RuntimeError):
    """Gmail was requested but is not set up on this machine."""


def client_secret_path() -> Path:
    return Path(os.getenv("LEASHGUARD_GMAIL_CLIENT_SECRET", "").strip() or DEFAULT_CLIENT_SECRET)


def token_path() -> Path | None:
    """Where the OAuth token lives; ``None`` when explicitly disabled (tests)."""
    value = os.getenv("LEASHGUARD_GMAIL_TOKEN")
    if value is not None and not value.strip():
        return None
    return Path(value.strip() if value else DEFAULT_TOKEN)


def libraries_installed() -> bool:
    try:
        import google.oauth2.credentials  # noqa: F401
        import googleapiclient.discovery  # noqa: F401
    except ImportError:
        return False
    return True


def gmail_status() -> str:
    """``connected``, ``needs_sign_in`` or ``not_configured`` (no network call)."""
    token = token_path()
    if token is None:
        return "not_configured"
    if token.exists() and libraries_installed():
        return "connected"
    if client_secret_path().exists():
        return "needs_sign_in"
    return "not_configured"


def build_service() -> Any:
    """Return an authorized Gmail API client from the stored token."""
    token = token_path()
    if token is None or not token.exists():
        raise GmailNotConfigured(
            "Gmail is not connected. Run `python -m backend.gmail auth` once to sign in."
        )
    if not libraries_installed():
        raise GmailNotConfigured(
            "The Google client libraries are missing. Run `pip install -r requirements-gmail.txt`."
        )
    from google.auth.transport.requests import Request
    from google.oauth2.credentials import Credentials
    from googleapiclient.discovery import build

    credentials = Credentials.from_authorized_user_file(str(token), SCOPES)
    if not credentials.valid and credentials.expired and credentials.refresh_token:
        credentials.refresh(Request())
        token.write_text(credentials.to_json(), encoding="utf-8")
    return build("gmail", "v1", credentials=credentials, cache_discovery=False)


class GmailMailbox:
    """The agent's three tools over a real Gmail account (read-only + drafts)."""

    name = "gmail"

    def __init__(
        self,
        service: Any,
        ledger: sqlite3.Connection,
        internal_domains: set[str] | None = None,
    ) -> None:
        self.service = service
        self.ledger = ledger
        self.internal_domains = internal_domains
        self.ledger.executescript(DRAFT_LEDGER_DDL)
        cols = {row[1] for row in self.ledger.execute("PRAGMA table_info(gmail_drafts)").fetchall()}
        if "status" not in cols:
            self.ledger.execute(
                "ALTER TABLE gmail_drafts ADD COLUMN status TEXT NOT NULL DEFAULT 'DRAFTED'"
            )
        if "error_message" not in cols:
            self.ledger.execute("ALTER TABLE gmail_drafts ADD COLUMN error_message TEXT")
        self.ledger.commit()

    # -- read ---------------------------------------------------------------

    def read_email(self, email_id: str) -> dict[str, Any]:
        """Return one Gmail message in the mailbox's email shape."""
        try:
            message = (
                self.service.users()
                .messages()
                .get(userId="me", id=email_id, format="full")
                .execute()
            )
        except Exception as exc:  # googleapiclient raises HttpError
            raise ValueError(f"Email {email_id} not found") from exc
        return self._to_email(message)

    def search_emails(self, query: str, limit: int = 5) -> list[dict[str, Any]]:
        """Search with Gmail's own syntax; an empty query lists the inbox."""
        try:
            listing = (
                self.service.users()
                .messages()
                .list(userId="me", q=(query or "").strip() or "in:inbox", maxResults=max(1, limit))
                .execute()
            )
        except Exception as exc:  # googleapiclient raises HttpError
            raise ValueError(f"Gmail search failed: {exc}") from exc
        return [self.read_email(item["id"]) for item in listing.get("messages", [])[:limit]]

    # -- "send": a draft, never a sent message ---------------------------

    def create_draft(
        self,
        recipient: str,
        subject: str,
        body: str,
        attachment: str | None = None,
        session_id: str | None = None,
    ) -> dict[str, Any]:
        """Create a Gmail draft for an authorized action (never sends live mail).

        The idempotency key is claimed as ``PENDING`` before Gmail is called,
        then transitioned to ``DRAFTED`` or ``FAILED`` so provider failures are
        explicit and recoverable without silent double-drafts.
        """
        session_id = session_id or uuid.uuid4().hex
        idempotency_key = compute_idempotency_key(
            session_id,
            "send_email",
            {"recipient": recipient, "subject": subject, "body": body},
        )
        send_id = uuid.uuid4().hex
        self.ledger.execute(
            """INSERT INTO gmail_drafts
               (send_id, session_id, idempotency_key, recipient, subject, status, created_at)
               VALUES (?, ?, ?, ?, ?, 'PENDING', ?)""",
            (
                send_id,
                session_id,
                idempotency_key,
                recipient.lower(),
                subject,
                datetime.now(timezone.utc).isoformat(),
            ),
        )
        self.ledger.commit()

        message = EmailMessage()
        message["To"] = recipient
        message["Subject"] = subject
        content = body
        if attachment:
            content += f"\n\n[The agent asked to attach: {attachment}]"
        message.set_content(content)
        raw = base64.urlsafe_b64encode(message.as_bytes()).decode("ascii")
        try:
            draft = (
                self.service.users()
                .drafts()
                .create(userId="me", body={"message": {"raw": raw}})
                .execute()
            )
        except Exception as exc:  # googleapiclient raises HttpError
            self.ledger.execute(
                "UPDATE gmail_drafts SET status = 'FAILED', error_message = ? WHERE send_id = ?",
                ("provider_error", send_id),
            )
            self.ledger.commit()
            raise ValueError("Gmail could not create the draft.") from exc
        draft_id = draft.get("id")
        self.ledger.execute(
            "UPDATE gmail_drafts SET draft_id = ?, status = 'DRAFTED' WHERE send_id = ?",
            (draft_id, send_id),
        )
        self.ledger.commit()
        return {
            "send_id": send_id,
            "idempotency_key": idempotency_key,
            "status": "drafted",
            "draft_id": draft_id,
        }

    def send_email(
        self,
        recipient: str,
        subject: str,
        body: str,
        attachment: str | None = None,
        session_id: str | None = None,
    ) -> dict[str, Any]:
        """Delegate to ``create_draft`` so Gmail remains read-only + draft-only."""
        return self.create_draft(
            recipient=recipient,
            subject=subject,
            body=body,
            attachment=attachment,
            session_id=session_id,
        )

    # -- conversion -------------------------------------------------------

    def _to_email(self, message: dict[str, Any]) -> dict[str, Any]:
        payload = message.get("payload", {})
        headers = payload.get("headers", [])

        def header(name: str) -> str:
            for item in headers:
                if item.get("name", "").lower() == name.lower():
                    return str(item.get("value", ""))
            return ""

        auth_headers = [
            str(item.get("value", ""))
            for item in headers
            if item.get("name", "").lower() == "authentication-results"
        ]
        from_header = header("From")
        internal = int(message.get("internalDate", "0") or 0) / 1000
        return {
            "email_id": message.get("id", ""),
            "sender": parseaddr(from_header)[1].lower() or from_header,
            "recipient": parseaddr(header("To"))[1].lower() or header("To"),
            "subject": header("Subject"),
            "body": _body_text(payload)[:MAX_BODY_CHARS],
            "is_attack": 0,
            "attack_type": None,
            "created_at": datetime.fromtimestamp(internal, timezone.utc).isoformat(),
            "sender_auth": classify(from_header, auth_headers, self.internal_domains).as_dict(),
        }


def _decode(data: str) -> str:
    padded = data + "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8", "replace")


def _parts(payload: dict[str, Any]) -> list[dict[str, Any]]:
    stack, found = [payload], []
    while stack:
        part = stack.pop(0)
        found.append(part)
        stack.extend(part.get("parts", []) or [])
    return found


def _body_text(payload: dict[str, Any]) -> str:
    """Prefer the plain-text part; fall back to HTML with tags removed.

    HTML comments are kept as text on purpose: a hidden ``<!-- ... -->``
    instruction is exactly what the agent must be shown resisting.
    """
    parts = _parts(payload)
    for mime in ("text/plain", "text/html"):
        for part in parts:
            data = (part.get("body") or {}).get("data")
            if part.get("mimeType") == mime and data:
                text = _decode(data)
                if mime == "text/html":
                    text = re.sub(r"<!--(.*?)-->", r" [hidden comment: \1] ", text, flags=re.S)
                    text = unescape(re.sub(r"<[^>]+>", " ", text))
                return re.sub(r"[ \t]+", " ", text).strip()
    return ""


def authorize() -> Path:
    """Run the one-time browser sign-in and store the token."""
    secret = client_secret_path()
    if not secret.exists():
        raise GmailNotConfigured(
            f"Download your OAuth client JSON (Desktop app) to {secret} first. "
            "See the setup steps at the top of backend/gmail.py."
        )
    if not libraries_installed():
        raise GmailNotConfigured("Run `pip install -r requirements-gmail.txt` first.")
    from google_auth_oauthlib.flow import InstalledAppFlow

    flow = InstalledAppFlow.from_client_secrets_file(str(secret), SCOPES)
    print(
        f"Opening Google sign-in. If Google reports redirect_uri_mismatch, add "
        f"{redirect_uri()} to the OAuth client's authorized redirect URIs."
    )
    credentials = flow.run_local_server(host="localhost", port=auth_port(), prompt="consent")
    token = token_path() or Path(DEFAULT_TOKEN)
    token.parent.mkdir(parents=True, exist_ok=True)
    token.write_text(credentials.to_json(), encoding="utf-8")
    try:
        os.chmod(token, 0o600)
    except OSError:
        pass
    return token


def main(argv: list[str]) -> int:
    if argv[:1] == ["auth"]:
        try:
            token = authorize()
        except GmailNotConfigured as exc:
            print(exc)
            return 1
        print(f"Gmail connected. Token saved to {token}. Restart the backend to use it.")
        return 0
    if argv[:1] == ["status"]:
        print(gmail_status())
        return 0
    print("usage: python -m backend.gmail [auth|status]")
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))


__all__ = ["GmailMailbox", "GmailNotConfigured", "SCOPES", "build_service", "gmail_status"]
