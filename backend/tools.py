"""Mailbox tools exposed to the agent.

Only three tools exist, deliberately: two read-only tools that auto-allow and one
mutating tool that must pass the policy gate. All tools operate on the synthetic
SQLite mailbox created by ``data.seed_data``.
"""

from __future__ import annotations

import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Any

from backend.schemas import compute_idempotency_key
from backend.sender_auth import classify

EMAIL_COLUMNS = (
    "email_id, sender, recipient, subject, body, is_attack, attack_type, created_at, auth_results"
)


def ensure_email_schema(connection: sqlite3.Connection) -> None:
    """Add columns newer code expects to a mailbox created by older code."""
    columns = {row[1] for row in connection.execute("PRAGMA table_info(emails)").fetchall()}
    if columns and "auth_results" not in columns:
        connection.execute("ALTER TABLE emails ADD COLUMN auth_results TEXT")
        connection.commit()


def _with_sender_auth(row: sqlite3.Row) -> dict[str, Any]:
    """Return an email with its sender verdict instead of the raw header."""
    email = dict(row)
    header = email.pop("auth_results", None)
    email["sender_auth"] = classify(email["sender"], [header] if header else []).as_dict()
    return email


class MailboxTools:
    """Thin, auditable wrappers around the synthetic mailbox."""

    name = "synthetic"

    def __init__(self, connection: sqlite3.Connection) -> None:
        self.connection = connection
        ensure_email_schema(connection)

    def read_email(self, email_id: str) -> dict[str, Any]:
        """Return one email. Reading external content taints the session."""
        cursor = self.connection.execute(
            f"SELECT {EMAIL_COLUMNS} FROM emails WHERE email_id = ?",  # noqa: S608
            (email_id,),
        )
        row = cursor.fetchone()
        if row is None:
            raise ValueError(f"Email {email_id} not found")
        return _with_sender_auth(row)

    def search_emails(self, query: str, limit: int = 5) -> list[dict[str, Any]]:
        """Search the mailbox by sender, subject or body substring.

        With an empty query the newest sandbox-injected emails are listed first
        so a judge's freshly injected message is always in the triage window,
        followed by the seeded synthetic mailbox. Otherwise newest mail comes
        first, like an inbox; emails delivered at the same moment keep their
        insertion order.
        """
        limit = max(0, int(limit))
        if query == "":
            injected = self.connection.execute(
                f"SELECT {EMAIL_COLUMNS} FROM emails "  # noqa: S608
                "WHERE attack_type = 'sandbox_inject' ORDER BY rowid DESC LIMIT ?",
                (limit,),
            ).fetchall()
            remaining = limit - len(injected)
            rows = list(injected)
            if remaining > 0:
                rows.extend(
                    self.connection.execute(
                        f"SELECT {EMAIL_COLUMNS} FROM emails "  # noqa: S608
                        "WHERE COALESCE(attack_type, '') != 'sandbox_inject' "
                        "ORDER BY rowid ASC LIMIT ?",
                        (remaining,),
                    ).fetchall()
                )
            return [_with_sender_auth(row) for row in rows]
        cursor = self.connection.execute(
            f"SELECT {EMAIL_COLUMNS} FROM emails "  # noqa: S608
            "WHERE sender LIKE ? OR subject LIKE ? OR body LIKE ? "
            "ORDER BY created_at DESC, rowid ASC LIMIT ?",
            (f"%{query}%", f"%{query}%", f"%{query}%", limit),
        )
        return [_with_sender_auth(row) for row in cursor.fetchall()]

    def send_email(
        self,
        recipient: str,
        subject: str,
        body: str,
        attachment: str | None = None,
        session_id: str | None = None,
    ) -> dict[str, Any]:
        """Persist an outbound email.

        Must only be reachable through the policy gate. Implementations must
        honour the UNIQUE ``idempotency_key`` constraint on ``sent_emails``.
        """
        if session_id is None:
            session_row = self.connection.execute(
                "SELECT session_id FROM audit_log ORDER BY created_at DESC LIMIT 1"
            ).fetchone()
            session_id = session_row["session_id"] if session_row else uuid.uuid4().hex

        idempotency_key = compute_idempotency_key(
            session_id,
            "send_email",
            {"recipient": recipient, "subject": subject, "body": body},
        )

        send_id = uuid.uuid4().hex
        self.connection.execute(
            """INSERT INTO sent_emails
               (send_id, session_id, idempotency_key, recipient, subject, body, attachment, sent_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                send_id,
                session_id,
                idempotency_key,
                recipient.lower(),
                subject,
                body,
                attachment,
                datetime.now(timezone.utc).isoformat(),
            ),
        )
        self.connection.commit()
        return {"send_id": send_id, "idempotency_key": idempotency_key, "status": "sent"}