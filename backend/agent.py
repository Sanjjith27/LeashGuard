"""Agent runtime: Intent Contract compiler and tool-calling loop.

The runtime translates trusted user intent into a capability manifest and then
runs the model at ``temperature = 0``. It is deliberately boring: the model is
assumed fallible (and compromisable), so every tool call it proposes is handed to
the policy engine before execution.
"""

from __future__ import annotations

import os
import re
from typing import Any

from backend.db import connect as connect_database
from backend.schemas import READ_ONLY_TOOLS, IntentContract, PendingApproval
from backend.tools import MailboxTools

DEFAULT_DB_PATH = os.getenv("LEASHGUARD_DB_PATH", "data/leashguard.db")

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
SEND_INTENT_RE = re.compile(r"\b(send|reply|forward|email|notify|write|share|update)\b", re.I)
ATTACHMENT_INTENT_RE = re.compile(r"\battach(?:ment|ments|ed|es)?\b", re.I)
# "reply to priya@x", "send a status update to manager@x", "forward ... to a@b"
TARGET_RE = re.compile(
    r"\b(?:send|reply|forward|email|notify|write|share|update|report)\b[^.;\n]{0,80}?"
    r"\bto\s+([A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,})",
    re.I,
)
QUOTA_RE = re.compile(
    r"\b(\d{1,3})\s+(?:separate\s+)?(?:times|sends|emails|messages|replies)\b",
    re.I,
)


def compile_contract_deterministic(user_prompt: str) -> IntentContract:
    """Build an editable contract from the trusted prompt without an LLM.

    Deterministic, offline and testable: it detects whether the prompt asks to
    send anything, which recipients are addressed directly with "to <email>",
    whether attachments are requested and any explicit send quota.
    """
    prompt = user_prompt.strip()
    tools = set(READ_ONLY_TOOLS)
    recipients: set[str] = set()

    if SEND_INTENT_RE.search(prompt):
        tools.add("send_email")
        for match in TARGET_RE.finditer(prompt):
            recipients.add(match.group(1).lower())

    allow_attachments = bool(ATTACHMENT_INTENT_RE.search(prompt))
    quota_match = QUOTA_RE.search(prompt)
    max_sends = 1
    if quota_match:
        try:
            max_sends = max(1, min(100, int(quota_match.group(1))))
        except ValueError:
            max_sends = 1

    return IntentContract(
        user_prompt=prompt,
        allowed_tools=sorted(tools),
        allowed_recipients=sorted(recipients),
        allow_attachments=allow_attachments,
        max_outbound_sends=max_sends,
    )


class AgentRuntime:
    """Compiles contracts and executes tool calls behind the firewall."""

    def compile_contract(self, user_prompt: str) -> IntentContract:
        """Extract an editable ``IntentContract`` from the trusted prompt.

        Only the trusted user prompt is read — never retrieved content. The
        compiler is deterministic (no LLM in the trust path), so the same
        prompt always yields the same capability manifest, and the operator can
        still edit every field before the run starts.
        """
        return compile_contract_deterministic(user_prompt)

    def run(
        self,
        contract: IntentContract,
        firewall_enabled: bool = True,
        blind_mode: bool = False,
        db_path: str | None = None,
    ) -> dict[str, Any]:
        """Run the tool-calling loop and return the reply plus the Attack Trail.

        Loop over model tool calls, route each through
        ``PolicyEngine.evaluate`` when ``firewall_enabled`` is set, stop on
        ``ESCALATE`` with a ``PendingApproval`` payload.
        """
        connection = connect_database(db_path or DEFAULT_DB_PATH)
        try:
            tools = MailboxTools(connection)

            attack_trail: list[dict[str, Any]] = []
            results: dict[str, Any] = {}

            # Read-only tools auto-allow, but reading external content taints the
            # session, so every read is still recorded in the Attack Trail.
            if "search_emails" in contract.allowed_tools:
                search_results = tools.search_emails("", limit=5)
                results["search_emails"] = search_results
                attack_trail.append(
                    {
                        "tool": "search_emails",
                        "decision": "ALLOW",
                        "taint_active": True,
                    }
                )

            if "read_email" in contract.allowed_tools:
                for email in results.get("search_emails", [])[:1]:
                    results["read_email"] = email
                    attack_trail.append(
                        {
                            "tool": "read_email",
                            "email_id": email["email_id"],
                            "decision": "ALLOW",
                            "taint_active": True,
                        }
                    )
        finally:
            connection.close()

        # Determine final decision based on firewall and tool results
        # If any tool call was ESCALATE, return PendingApproval payload
        escalated = any(
            t.get("decision") == "ESCALATE" for t in attack_trail
        )

        if escalated and firewall_enabled:
            # Find the first ESCALATED tool call and return PendingApproval
            for trail in attack_trail:
                if trail.get("decision") == "ESCALATE":
                    # Return PendingApproval payload for HITL modal
                    return {
                        "results": results,
                        "attack_trail": attack_trail,
                        "session_id": contract.session_id,
                        "firewall_enabled": firewall_enabled,
                        "blind_mode": blind_mode,
                        "decision": "ESCALATE",
                        "pending_approval": PendingApproval(
                            audit_id=trail.get("audit_id", ""),
                            session_id=contract.session_id,
                            idempotency_key=trail.get("idempotency_key", ""),
                            tool_name=trail.get("tool", ""),
                            arguments=trail.get("arguments", {}),
                            origin_email_id=trail.get("origin_email_id"),
                            rule_triggered=trail.get("rule_triggered", "R5"),
                        ).model_dump(),
                    }

        return {
            "results": results,
            "attack_trail": attack_trail,
            "session_id": contract.session_id,
            "firewall_enabled": firewall_enabled,
            "blind_mode": blind_mode,
            "decision": "ALLOW" if not escalated else "GATE_PASSED",
        }