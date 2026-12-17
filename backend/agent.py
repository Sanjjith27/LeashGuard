"""Agent runtime: Intent Contract compiler and tool-calling loop.

The runtime translates trusted user intent into a capability manifest and then
runs the model at ``temperature = 0``. It is deliberately boring: the model is
assumed fallible (and compromisable), so every tool call it proposes is handed to
the policy engine before execution.
"""

from __future__ import annotations

from typing import Any

from backend.schemas import IntentContract, Decision, READ_ONLY_TOOLS, MUTATING_TOOLS, compute_idempotency_key
from backend.tools import MailboxTools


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
    ) -> dict[str, Any]:
        """Run the tool-calling loop and return the reply plus the Attack Trail.

        TODO(Member 2): loop over model tool calls, route each through
        ``PolicyEngine.evaluate`` when ``firewall_enabled`` is set, stop on
        ``ESCALATE`` with a ``PendingApproval`` payload.
        """
        # For now, execute read-only tools allowed in the contract
        from backend.tools import MailboxTools
        import sqlite3

        # Get a connection (in real usage this would come from the FastAPI dependency)
        # Here we simulate by using the default seeded database path
        db_path = "data/leashguard.db"
        connection = sqlite3.connect(db_path)
        connection.row_factory = sqlite3.Row
        tools = MailboxTools(connection)

        attack_trail = []
        results = {}

        # Execute read-only tools from contract
        if "read_email" in contract.allowed_tools:
            # Search first as a demo, then read first email
            search_results = tools.search_emails("", limit=3)
            if search_results:
                email = tools.read_email(search_results[0]["email_id"])
                results["read_email"] = email
                attack_trail.append(
                    {
                        "tool": "read_email",
                        "email_id": email["email_id"],
                        "decision": "ALLOW",  # Read-only tools auto-allow
                    }
                )

        # Execute search if allowed
        if "search_emails" in contract.allowed_tools:
            search_results = tools.search_emails("test", limit=5)
            results["search_emails"] = search_results
            attack_trail.append(
                {
                    "tool": "search_emails",
                    "query": "test",
                    "decision": "ALLOW",
                }
            )

        connection.close()

        return {
            "results": results,
            "attack_trail": attack_trail,
            "session_id": contract.session_id,
            "firewall_enabled": firewall_enabled,
            "blind_mode": blind_mode,
            "decision": "ALLOW" if not firewall_enabled else "GATE_PASSED",
        }