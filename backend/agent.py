"""Agent runtime: Intent Contract compiler and tool-calling loop.

The runtime translates trusted user intent into a capability manifest and then
runs the model at ``temperature = 0``. It is deliberately boring: the model is
assumed fallible (and compromisable), so every tool call it proposes is handed to
the policy engine before execution.
"""

from __future__ import annotations

from typing import Any

from backend.schemas import IntentContract


class AgentRuntime:
    """Compiles contracts and executes tool calls behind the firewall."""

    def compile_contract(self, user_prompt: str) -> IntentContract:
        """Extract an editable ``IntentContract`` from the trusted prompt.

        Uses a single structured-output call over the user prompt only — never
        over retrieved content. The user reviews the result before the run.

        TODO(Member 2): prompt the model with a strict JSON schema, validate
        with Pydantic, and fall back to a minimal read-only contract on failure.
        """
        raise NotImplementedError("contract compilation is implemented by Member 2")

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
        raise NotImplementedError("agent loop is implemented by Member 2")
