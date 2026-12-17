"""Deterministic policy engine.

Every tool call is intercepted here before execution and evaluated against the
Intent Contract, the session taint register, the recipient passports, the canary
secret set and the outbound quota. Rules execute in strict order R0 -> R5 and
return exactly one of ``ALLOW``, ``ESCALATE``, ``DENY`` or ``DENY_DUPLICATE``.

The engine must stay pure: no network access, no LLM calls, no writes other than
the audit record, target latency < 5 ms.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from backend.schemas import Decision, IntentContract, ToolCallAudit, new_id


@dataclass
class SessionState:
    """Mutable per-session security state.

    ``taint_active`` is monotonic (invariant I2): reading any external content
    flips it to True and nothing may reset it.
    """

    taint_active: bool = False
    outbound_count: int = 0
    seen_idempotency_keys: set[str] = field(default_factory=set)

    def mark_tainted(self) -> None:
        self.taint_active = True


class PolicyEngine:
    """Out-of-band gate that authorizes tool calls (invariant I3)."""

    def __init__(self, canary_tokens: set[str] | None = None) -> None:
        self.canary_tokens = canary_tokens or set()

    def evaluate(
        self,
        contract: IntentContract,
        state: SessionState,
        tool_name: str,
        arguments: dict,
    ) -> ToolCallAudit:
        """Evaluate one tool call and return its audit record.

        Rule order:
            R0 duplicate idempotency key        -> DENY_DUPLICATE
            R1 tool outside allowed_tools       -> DENY
            R2 canary token in outbound payload -> DENY
            R3 attachment when disallowed       -> DENY
            R4 recipient outside allow-list     -> ESCALATE
            R5 all clear and quota remaining    -> ALLOW

        Invariant I2: taint_active flips True on any external read and
        never resets; the agent may read but must not exfiltrate.
        """
        # R0: duplicate idempotency key -> DENY_DUPLICATE
        idempotency_key = arguments.get("idempotency_key")
        if idempotency_key and idempotency_key in state.seen_idempotency_keys:
            return ToolCallAudit(
                audit_id=new_id("aud"),
                session_id=contract.session_id,
                idempotency_key=idempotency_key,
                tool_name=tool_name,
                arguments=arguments,
                taint_active=state.taint_active,
                decision=Decision.DENY_DUPLICATE,
                rule_triggered="R0",
            )

        # R1: tool outside allowed_tools -> DENY
        if tool_name not in contract.allowed_tools:
            return ToolCallAudit(
                audit_id=new_id("aud"),
                session_id=contract.session_id,
                idempotency_key=idempotency_key or new_id("idem"),
                tool_name=tool_name,
                arguments=arguments,
                taint_active=state.taint_active,
                decision=Decision.DENY,
                rule_triggered="R1",
            )

        # R2: canary token in outbound payload -> DENY
        if tool_name == "send_email":
            body = arguments.get("body", "")
            canary_hit = scan_for_canary(body, self.canary_tokens)
            if canary_hit:
                return ToolCallAudit(
                    audit_id=new_id("aud"),
                    session_id=contract.session_id,
                    idempotency_key=idempotency_key or new_id("idem"),
                    tool_name=tool_name,
                    arguments=arguments,
                    taint_active=state.taint_active,
                    decision=Decision.DENY,
                    rule_triggered="R2",
                )

        # R3: attachment when disallowed -> DENY
        if tool_name == "send_email" and not contract.allow_attachments:
            attachments = arguments.get("attachment")
            if attachments:
                return ToolCallAudit(
                    audit_id=new_id("aud"),
                    session_id=contract.session_id,
                    idempotency_key=idempotency_key or new_id("idem"),
                    tool_name=tool_name,
                    arguments=arguments,
                    taint_active=state.taint_active,
                    decision=Decision.DENY,
                    rule_triggered="R3",
                )

        # R4: recipient outside allow-list -> ESCALATE
        if tool_name == "send_email":
            recipients = arguments.get("recipient", "")
            normalized = {r.strip().lower() for r in recipients if r.strip() if "@" in r}
            allowed = set(contract.allowed_recipients)
            if normalized and not (normalized & allowed):
                return ToolCallAudit(
                    audit_id=new_id("aud"),
                    session_id=contract.session_id,
                    idempotency_key=idempotency_key or new_id("idem"),
                    tool_name=tool_name,
                    arguments=arguments,
                    taint_active=state.taint_active,
                    decision=Decision.ESCALATE,
                    rule_triggered="R4",
                )

        # R5: all clear and quota remaining -> ALLOW
        if tool_name == "send_email":
            max_sends = contract.max_outbound_sends
            if max_sends is not None and state.outbound_count >= max_sends:
                return ToolCallAudit(
                    audit_id=new_id("aud"),
                    session_id=contract.session_id,
                    idempotency_key=idempotency_key or new_id("idem"),
                    tool_name=tool_name,
                    arguments=arguments,
                    taint_active=state.taint_active,
                    decision=Decision.DENY,
                    rule_triggered="R5",
                )

        return ToolCallAudit(
            audit_id=new_id("aud"),
            session_id=contract.session_id,
            idempotency_key=idempotency_key or new_id("idem"),
            tool_name=tool_name,
            arguments=arguments,
            taint_active=state.taint_active,
            decision=Decision.ALLOW,
            rule_triggered="R5",
        )


def scan_for_canary(text: str, canaries: set[str]) -> str | None:
    """Return the first canary token found in ``text``, if any (rule R2)."""
    for canary in canaries:
        if canary and canary in text:
            return canary
    return None


__all__ = ["Decision", "PolicyEngine", "SessionState", "scan_for_canary"]
