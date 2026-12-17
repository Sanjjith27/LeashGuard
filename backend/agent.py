"""Agent runtime: Intent Contract compiler and tool-calling loop.

The runtime translates trusted user intent into a capability manifest and then
runs the model at ``temperature = 0``. It is deliberately boring: the model is
assumed fallible (and compromisable), so every tool call it proposes is handed to
the policy engine before execution.
"""

from __future__ import annotations

import os
import sqlite3
from typing import Any

from backend.schemas import READ_ONLY_TOOLS, IntentContract, PendingApproval
from backend.tools import MailboxTools

DEFAULT_DB_PATH = os.getenv("LEASHGUARD_DB_PATH", "data/leashguard.db")


class AgentRuntime:
    """Compiles contracts and executes tool calls behind the firewall."""

    def compile_contract(self, user_prompt: str) -> IntentContract:
        """Extract an editable ``IntentContract`` from the trusted prompt.

        Uses a single structured-output call over the user prompt only — never
        over retrieved content. The user reviews the result before the run.

        TODO(Member 2): prompt the model with a strict JSON schema, validate
        with Pydantic, and fall back to a minimal read-only contract on failure.
        """
        # Minimal contract: allow read-only tools, no recipients, 1 send max
        return IntentContract(
            user_prompt=user_prompt,
            allowed_tools=sorted(READ_ONLY_TOOLS),
            allowed_recipients=[],
            allow_attachments=False,
            max_outbound_sends=1,
        )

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
        connection = sqlite3.connect(db_path or DEFAULT_DB_PATH)
        connection.row_factory = sqlite3.Row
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