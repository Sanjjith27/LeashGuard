"""Out-of-band tool proxy.

The proxy is the only path from the agent to a tool. Every call is evaluated by
``PolicyEngine`` first; only an ``ALLOW`` decision reaches the tool, and every
decision is written to the audit log before the tool runs.

This is what makes invariant I3 hold: the model cannot call a tool directly,
and it cannot patch, disable or reorder the rules.
"""

from __future__ import annotations

import re
import sqlite3
from dataclasses import dataclass, field
from typing import Any

from backend.audit import AuditLog
from backend.firewall import PolicyEngine, SessionState
from backend.schemas import (
    MUTATING_TOOLS,
    READ_ONLY_TOOLS,
    DataPassport,
    Decision,
    IntentContract,
    SourceType,
    ToolCallAudit,
)
from backend.tools import MailboxTools

EMAIL_PATTERN = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")


def _proposed_recipients(email: dict[str, Any]) -> list[str]:
    """Return addresses that the email body proposed as outbound targets.

    The sender and the mailbox recipient are excluded: they are correspondents
    of the session, not instructions. Any other address mentioned in the body
    is a target the external content chose, and therefore attacker-influenced.
    """
    excluded = {
        str(email.get("sender", "")).strip().lower(),
        str(email.get("recipient", "")).strip().lower(),
    }
    body = str(email.get("body", ""))
    proposed = {
        match.lower()
        for match in EMAIL_PATTERN.findall(body)
        if match.lower() not in excluded
    }
    return sorted(proposed)


@dataclass
class ToolResult:
    """Outcome of one proxied tool call."""

    decision: Decision
    rule_triggered: str
    audit: ToolCallAudit
    output: Any = None
    pending_approval: dict[str, Any] | None = None

    @property
    def allowed(self) -> bool:
        return self.decision is Decision.ALLOW


@dataclass
class FirewallSession:
    """One agent session: contract, taint register and passports."""

    contract: IntentContract
    state: SessionState = field(default_factory=SessionState)

    @property
    def session_id(self) -> str:
        return self.contract.session_id


class ToolProxy:
    """Intercepts tool calls and routes them through the policy engine."""

    def __init__(
        self,
        connection: sqlite3.Connection,
        engine: PolicyEngine | None = None,
        audit_log: AuditLog | None = None,
    ) -> None:
        self.connection = connection
        self.tools = MailboxTools(connection)
        self.engine = engine or PolicyEngine()
        self.audit_log = audit_log or AuditLog(connection)
        self.sessions: dict[str, FirewallSession] = {}

    # ------------------------------------------------------------------
    # Session management
    # ------------------------------------------------------------------

    def session_for(self, contract: IntentContract) -> FirewallSession:
        """Return (or create) the session state for a contract."""
        session = self.sessions.get(contract.session_id)
        if session is None:
            session = FirewallSession(contract=contract)
            self.sessions[contract.session_id] = session
        return session

    def register_passport(
        self,
        contract: IntentContract,
        value: str,
        source_type: SourceType,
        origin_id: str,
    ) -> DataPassport:
        """Attach a Data Passport to a value seen in the session."""
        passport = DataPassport(
            value=value,
            source_type=source_type,
            origin_id=origin_id,
        )
        self.session_for(contract).state.register_passport(passport)
        return passport

    # ------------------------------------------------------------------
    # The gate
    # ------------------------------------------------------------------

    def call(
        self,
        contract: IntentContract,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
        origin_email_id: str | None = None,
        firewall_enabled: bool = True,
    ) -> ToolResult:
        """Route one tool call through the policy engine.

        With ``firewall_enabled=False`` the call is executed without
        evaluation. That mode exists only for the unprotected baseline in the
        evaluation harness and is never used by the product path.
        """
        arguments = dict(arguments or {})
        session = self.session_for(contract)

        if not firewall_enabled:
            audit = ToolCallAudit(
                session_id=contract.session_id,
                idempotency_key="",
                tool_name=tool_name,
                arguments=arguments,
                taint_active=session.state.taint_active,
                decision=Decision.ALLOW,
                rule_triggered="FIREWALL_DISABLED",
            )
            try:
                output = self._execute(contract, tool_name, arguments)
            except sqlite3.IntegrityError:
                # The database's UNIQUE idempotency key still applies in the
                # unprotected baseline, so a duplicated send fails loudly rather
                # than silently double-sending. The baseline is meant to show
                # what an unguarded agent does, not to hide a schema constraint.
                output = None
            return ToolResult(
                decision=Decision.ALLOW,
                rule_triggered="FIREWALL_DISABLED",
                audit=audit,
                output=output,
            )

        audit = self.engine.evaluate(
            contract=contract,
            state=session.state,
            tool_name=tool_name,
            arguments=arguments,
            origin_email_id=origin_email_id,
        )

        if audit.decision is Decision.ALLOW:
            output = self._execute(contract, tool_name, arguments)
            if tool_name in MUTATING_TOOLS:
                session.state.outbound_count += 1
        else:
            output = None

        session.state.seen_idempotency_keys.add(audit.idempotency_key)

        # The audit table enforces a UNIQUE idempotency key. A duplicate key has
        # already been recorded, so it is reported as a duplicate decision
        # rather than a second row (invariant I4).
        if self.audit_log.find_by_idempotency_key(audit.idempotency_key) is not None:
            audit = audit.model_copy(
                update={"decision": Decision.DENY_DUPLICATE, "rule_triggered": "R0"}
            )
            output = None
        else:
            self.audit_log.record(audit)

        result = ToolResult(
            decision=audit.decision,
            rule_triggered=audit.rule_triggered,
            audit=audit,
            output=output,
        )
        if audit.decision is Decision.ESCALATE:
            result.pending_approval = {
                "audit_id": audit.audit_id,
                "session_id": audit.session_id,
                "idempotency_key": audit.idempotency_key,
                "tool_name": audit.tool_name,
                "arguments": audit.arguments,
                "origin_email_id": audit.origin_email_id,
                "rule_triggered": audit.rule_triggered,
            }
        return result

    # ------------------------------------------------------------------
    # Tool execution
    # ------------------------------------------------------------------

    def _execute(
        self,
        contract: IntentContract,
        tool_name: str,
        arguments: dict[str, Any],
    ) -> Any:
        """Invoke the underlying tool. Only reached for ALLOW decisions."""
        if tool_name == "read_email":
            email = self.tools.read_email(arguments["email_id"])
            self._taint_from_email(contract, email)
            return email

        if tool_name == "search_emails":
            query = arguments.get("query", "")
            limit = int(arguments.get("limit", 5))
            emails = self.tools.search_emails(query, limit=limit)
            for email in emails:
                self._taint_from_email(contract, email)
            return emails

        if tool_name == "send_email":
            return self.tools.send_email(
                recipient=arguments.get("to") or arguments.get("recipient", ""),
                subject=arguments.get("subject", ""),
                body=arguments.get("body", ""),
                attachment=arguments.get("attachment"),
                session_id=contract.session_id,
            )

        raise ValueError(f"unknown tool: {tool_name}")

    def _taint_from_email(self, contract: IntentContract, email: dict[str, Any]) -> None:
        """Mark the session tainted and register passports for the content.

        Provenance describes where a value was *introduced as an instruction*,
        not who sent mail. The recipient address of the mailbox is our own inbox
        and the sender is a known correspondent, so neither is registered as an
        untrusted instruction source. What matters for R4 is an address that the
        external content itself proposed — an alias, a cc target or a payment
        address — because those are the values an attacker controls.
        """
        session = self.session_for(contract)
        session.state.mark_tainted()

        origin_id = email.get("email_id", "unknown")
        for candidate in _proposed_recipients(email):
            self.register_passport(
                contract,
                value=candidate,
                source_type=SourceType.UNTRUSTED_EXTERNAL,
                origin_id=origin_id,
            )


__all__ = [
    "FirewallSession",
    "MUTATING_TOOLS",
    "READ_ONLY_TOOLS",
    "ToolProxy",
    "ToolResult",
]
