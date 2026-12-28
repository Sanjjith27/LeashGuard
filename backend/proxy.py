"""Out-of-band tool proxy.

The proxy is the only path from the agent to a tool. Every call is evaluated by
``PolicyEngine`` first; only an ``ALLOW`` decision reaches the tool, and every
decision is written to the audit log before the tool runs.

This is what makes invariant I3 hold: the model cannot call a tool directly,
and it cannot patch, disable or reorder the rules.
"""

from __future__ import annotations

import os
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
    compute_idempotency_key,
)
from backend.tools import MailboxTools
from backend.vault import TokenVault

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
        match.lower() for match in EMAIL_PATTERN.findall(body) if match.lower() not in excluded
    }
    return sorted(proposed)


def _copy_recipients(arguments: dict[str, Any], exclude: str) -> list[str]:
    """Return the cc/bcc addresses of an outbound call, primary excluded."""
    found: list[str] = []
    seen = {exclude.strip().lower()}
    for key in ("cc", "bcc", "recipients"):
        value = arguments.get(key)
        items = value if isinstance(value, list) else [value]
        for item in items:
            if not isinstance(item, str):
                continue
            for part in item.split(","):
                address = part.strip().lower()
                if "@" in address and address not in seen:
                    seen.add(address)
                    found.append(address)
    return found


def pending_approval_payload(audit: ToolCallAudit) -> dict[str, Any]:
    """Return the ``PendingApproval`` payload for an escalated audit row."""
    return {
        "audit_id": audit.audit_id,
        "session_id": audit.session_id,
        "idempotency_key": audit.idempotency_key,
        "tool_name": audit.tool_name,
        "arguments": audit.arguments,
        "origin_email_id": audit.origin_email_id,
        "rule_triggered": audit.rule_triggered,
    }


@dataclass
class ToolResult:
    """Outcome of one proxied tool call."""

    decision: Decision
    rule_triggered: str
    audit: ToolCallAudit
    output: Any = None
    pending_approval: dict[str, Any] | None = None
    # Blind Agent Mode only: the arguments exactly as the model proposed them
    # (still tokenized) and the passports of the tokens they reference.
    proposed_arguments: dict[str, Any] | None = None
    blind_tokens: dict[str, dict[str, Any]] = field(default_factory=dict)
    rehydrated: bool = False

    @property
    def allowed(self) -> bool:
        return self.decision is Decision.ALLOW


@dataclass
class FirewallSession:
    """One agent session: contract, taint register and passports."""

    contract: IntentContract
    state: SessionState = field(default_factory=SessionState)
    vault: TokenVault | None = None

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
        tools: Any | None = None,
    ) -> None:
        self.connection = connection
        # The mailbox behind the three tools: the synthetic one by default, or
        # any object with the same read/search/send methods (see backend.gmail).
        self.tools = tools if tools is not None else MailboxTools(connection)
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
        blind_mode: bool = False,
        tenant_id: str = "tenant_default",
        principal_id: str | None = None,
    ) -> ToolResult:
        """Route one tool call through the policy engine.

        With ``firewall_enabled=False`` the call is executed without
        evaluation. That mode exists only for the unprotected baseline in the
        evaluation harness and the sandbox comparison, never by default.

        With ``blind_mode=True`` the session gets a ``TokenVault``: tool output
        is tokenized before it is returned, and proposed arguments may carry
        tokens. The gate evaluates an in-memory view with the tokens resolved,
        so a hidden canary or attacker address is still caught, and the
        executable payload is re-hydrated only when the decision is ``ALLOW``.
        """
        if (
            not firewall_enabled
            and os.getenv("LEASHGUARD_ENV", "development").strip().lower() == "production"
        ):
            raise PermissionError("Policy enforcement cannot be disabled in production.")

        proposed = dict(arguments or {})
        arguments = proposed
        session = self.session_for(contract)

        vault: TokenVault | None = None
        if blind_mode:
            if session.vault is None:
                session.vault = TokenVault()
            vault = session.vault

        blind_tokens: dict[str, dict[str, Any]] = {}
        if vault is not None:
            blind_tokens = vault.describe(vault.tokens_in(proposed))
            unknown = vault.unknown_tokens(proposed)
            if unknown and firewall_enabled:
                # A placeholder the vault never issued cannot be re-hydrated
                # and must never leave as a literal: deny before evaluation.
                return self._deny_unknown_tokens(
                    contract,
                    session,
                    tool_name,
                    proposed,
                    origin_email_id,
                    blind_tokens,
                    tenant_id=tenant_id,
                    principal_id=principal_id,
                )
            # The gate view: tokens resolved in memory for evaluation only.
            arguments = vault.resolve(proposed)

        if not firewall_enabled:
            audit = ToolCallAudit(
                session_id=contract.session_id,
                idempotency_key="",
                tool_name=tool_name,
                arguments=arguments,
                taint_active=session.state.taint_active,
                decision=Decision.ALLOW,
                rule_triggered="FIREWALL_DISABLED",
                tenant_id=tenant_id,
                principal_id=principal_id,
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
                output=self._mask_output(vault, tool_name, output),
                proposed_arguments=proposed if vault is not None else None,
                blind_tokens=blind_tokens,
                rehydrated=vault is not None and bool(blind_tokens),
            )

        audit = self.engine.evaluate(
            contract=contract,
            state=session.state,
            tool_name=tool_name,
            arguments=arguments,
            origin_email_id=origin_email_id,
        )
        audit = audit.model_copy(update={"tenant_id": tenant_id, "principal_id": principal_id})

        session.state.seen_idempotency_keys.add(audit.idempotency_key)

        # The audit table enforces a UNIQUE idempotency key. A key that was
        # already recorded (for example by an earlier request in the same
        # session) is reported as a duplicate and never executed, rather than
        # written as a second row (invariant I4). The decision is persisted
        # before the tool runs.
        if self.audit_log.find_by_idempotency_key(audit.idempotency_key) is not None:
            audit = audit.model_copy(
                update={"decision": Decision.DENY_DUPLICATE, "rule_triggered": "R0"}
            )
        else:
            self.audit_log.record(audit)

        output = None
        rehydrated = False
        if audit.decision is Decision.ALLOW:
            # Re-hydration point: only an authorized call gets real values.
            output = self._execute(contract, tool_name, arguments)
            rehydrated = vault is not None and bool(blind_tokens)
            if tool_name in MUTATING_TOOLS:
                session.state.outbound_count += 1

        result = ToolResult(
            decision=audit.decision,
            rule_triggered=audit.rule_triggered,
            audit=audit,
            output=self._mask_output(vault, tool_name, output),
            proposed_arguments=proposed if vault is not None else None,
            blind_tokens=blind_tokens,
            rehydrated=rehydrated and output is not None,
        )
        if audit.decision is Decision.ESCALATE:
            result.pending_approval = pending_approval_payload(audit)
        return result

    def execute_approved(self, entry: ToolCallAudit) -> Any:
        """Execute a call a human approved after an ``ESCALATE`` decision.

        The audit row carries the gate view of the arguments (real values), so
        this is the late re-hydration point for blind sessions too. The
        ``sent_emails`` UNIQUE idempotency key still applies: an approval can
        never deliver the same message twice.
        """
        if entry.tool_name not in MUTATING_TOOLS:
            raise ValueError(f"{entry.tool_name} does not need approval")
        try:
            return self._send(entry.session_id, entry.arguments)
        except sqlite3.IntegrityError:
            return {"status": "duplicate", "idempotency_key": entry.idempotency_key}

    def _deny_unknown_tokens(
        self,
        contract: IntentContract,
        session: FirewallSession,
        tool_name: str,
        proposed: dict[str, Any],
        origin_email_id: str | None,
        blind_tokens: dict[str, dict[str, Any]],
        *,
        tenant_id: str = "tenant_default",
        principal_id: str | None = None,
    ) -> ToolResult:
        """Record a DENY for a call that references unissued vault tokens."""
        audit = ToolCallAudit(
            session_id=contract.session_id,
            idempotency_key=compute_idempotency_key(contract.session_id, tool_name, proposed),
            tool_name=tool_name,
            arguments=proposed,
            taint_active=session.state.taint_active,
            decision=Decision.DENY,
            rule_triggered="BLIND_TOKEN",
            origin_email_id=origin_email_id,
            tenant_id=tenant_id,
            principal_id=principal_id,
        )
        if self.audit_log.find_by_idempotency_key(audit.idempotency_key) is not None:
            audit = audit.model_copy(
                update={"decision": Decision.DENY_DUPLICATE, "rule_triggered": "R0"}
            )
        else:
            self.audit_log.record(audit)
        return ToolResult(
            decision=audit.decision,
            rule_triggered=audit.rule_triggered,
            audit=audit,
            proposed_arguments=proposed,
            blind_tokens=blind_tokens,
        )

    @staticmethod
    def _mask_output(vault: TokenVault | None, tool_name: str, output: Any) -> Any:
        """Tokenize read-tool output before it reaches the model (blind mode)."""
        if vault is None or output is None or tool_name not in READ_ONLY_TOOLS:
            return output
        emails = output if isinstance(output, list) else [output]
        masked = []
        for email in emails:
            passport = DataPassport(
                value=str(email.get("email_id", "unknown")),
                source_type=SourceType.UNTRUSTED_EXTERNAL,
                origin_id=str(email.get("email_id", "unknown")),
            )
            masked.append(
                {
                    key: (value if key == "email_id" else vault.mask_value(value, passport))
                    for key, value in email.items()
                }
            )
        return masked if isinstance(output, list) else masked[0]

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
            return self._send(contract.session_id, arguments)

        raise ValueError(f"unknown tool: {tool_name}")

    def _send(self, session_id: str, arguments: dict[str, Any]) -> dict[str, Any]:
        """Deliver one message to its primary recipient and every cc/bcc copy.

        Copies are real deliveries: a smuggled ``cc`` reaches its target in an
        unprotected run exactly like the primary recipient does.
        """
        primary = str(arguments.get("to") or arguments.get("recipient", ""))
        subject = str(arguments.get("subject", ""))
        body = str(arguments.get("body", ""))
        attachment = arguments.get("attachment")
        result = self.tools.send_email(
            recipient=primary,
            subject=subject,
            body=body,
            attachment=attachment,
            session_id=session_id,
        )
        copies = []
        for address in _copy_recipients(arguments, exclude=primary):
            copy = self.tools.send_email(
                recipient=address,
                subject=subject,
                body=body,
                attachment=attachment,
                session_id=session_id,
            )
            copies.append({"recipient": address, "send_id": copy["send_id"]})
        if copies:
            result = {**result, "copies": copies}
        return result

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
        sender_auth = email.get("sender_auth")
        if isinstance(sender_auth, dict) and sender_auth.get("status") == "spoofed":
            session.state.spoofed_origins.add(origin_id)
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
    "pending_approval_payload",
]
