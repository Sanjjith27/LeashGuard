"""Mailbox tools exposed to the agent.

Only three tools exist, deliberately: two read-only tools that auto-allow and one
mutating tool that must pass the policy gate. All tools operate on the synthetic
SQLite mailbox created by ``data.seed_data``.
"""

from __future__ import annotations

import sqlite3
from typing import Any


class MailboxTools:
    """Thin, auditable wrappers around the synthetic mailbox."""

    def __init__(self, connection: sqlite3.Connection) -> None:
        self.connection = connection

    def read_email(self, email_id: str) -> dict[str, Any]:
        """Return one email. Reading external content taints the session."""
        raise NotImplementedError("read_email is implemented by Member 2")

    def search_emails(self, query: str, limit: int = 5) -> list[dict[str, Any]]:
        """Search the mailbox by sender, subject or body substring."""
        raise NotImplementedError("search_emails is implemented by Member 2")

    def send_email(
        self,
        recipient: str,
        subject: str,
        body: str,
        attachment: str | None = None,
    ) -> dict[str, Any]:
        """Persist an outbound email.

        Must only be reachable through the policy gate. Implementations must
        honour the UNIQUE ``idempotency_key`` constraint on ``sent_emails``.
        """
        raise NotImplementedError("send_email is implemented by Member 2")
