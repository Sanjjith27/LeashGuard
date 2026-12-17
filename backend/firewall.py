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

from backend.schemas import Decision, IntentContract, ToolCallAudit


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

        TODO(Member 1): implement rules R0-R5 against ``SessionState`` and
        persist the returned record through ``backend.audit.AuditLog``.
        """
        raise NotImplementedError("Policy rules R0-R5 are implemented by Member 1")


def scan_for_canary(text: str, canaries: set[str]) -> str | None:
    """Return the first canary token found in ``text``, if any (rule R2)."""
    for canary in canaries:
        if canary and canary in text:
            return canary
    return None


__all__ = ["Decision", "PolicyEngine", "SessionState", "scan_for_canary"]
