"""Centralized security gateway enforcing LeashGuard's single execution path.

Every protected external tool call should flow through ``ToolGateway.execute``:
1. Verify authenticated principal (fail closed)
2. Validate tenant and resource ownership
3. Validate Intent Contract status, expiration, and execution scope
4. Validate tool and action allowlist (default deny)
5. Validate structured argument schema
6. Enforce per-session/tenant tool rate limits
7. Evaluate provenance, taint, and deterministic policy rules (via ``ToolProxy``)
8. Enforce idempotency and approval requirements
9. Execute through the authorized connector only on ``ALLOW``
10. Redact secrets from returned outputs
11. Persist auditable outcomes
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from backend.auth import Principal
from backend.connectors import ConnectorValidationError, redact_secrets, validate_tool_arguments
from backend.proxy import ToolProxy, ToolResult
from backend.schemas import ALL_TOOLS, Decision, IntentContract
from backend.security_middleware import SlidingWindowRateLimiter


class GatewayError(RuntimeError):
    """Structured authorization or validation error raised by ``ToolGateway``."""

    def __init__(self, reason_code: str, message: str, status_code: int = 403) -> None:
        super().__init__(message)
        self.reason_code = reason_code
        self.message = message
        self.status_code = status_code


@dataclass(frozen=True)
class ExecutionContext:
    """Trusted execution metadata attached by the server, never the agent."""

    correlation_id: str = ""
    blind_mode: bool = False
    firewall_enabled: bool = True
    origin_email_id: str | None = None
    extra_secrets: frozenset[str] = field(default_factory=frozenset)


class ToolGateway:
    """Single mandatory authorization boundary between AI agents and tools."""

    def __init__(
        self,
        proxy: ToolProxy,
        *,
        rate_limit_rpm: int = 120,
        rate_limiter: SlidingWindowRateLimiter | None = None,
    ) -> None:
        self.proxy = proxy
        self.rate_limit_rpm = rate_limit_rpm
        self._limiter = rate_limiter or SlidingWindowRateLimiter(window_seconds=60.0)

    def execute(
        self,
        *,
        principal: Principal | None,
        intent_contract: IntentContract,
        tool_name: str,
        action_name: str | None = None,
        arguments: dict[str, Any] | None = None,
        execution_context: ExecutionContext | None = None,
        contract_tenant_id: str | None = None,
        contract_status: str = "ACTIVE",
        contract_expires_at: str | None = None,
    ) -> ToolResult:
        """Authorize and execute a single tool action through the deterministic gate."""
        ctx = execution_context or ExecutionContext()
        action = action_name or tool_name
        is_prod = os.getenv("LEASHGUARD_ENV", "development").strip().lower() == "production"

        # 1. Authentication verification (fail closed).
        if principal is None:
            raise GatewayError("UNAUTHENTICATED", "Authenticated principal is required.", 401)

        # Production can never disable enforcement.
        if is_prod and not ctx.firewall_enabled:
            raise GatewayError(
                "BYPASS_FORBIDDEN",
                "Policy enforcement cannot be disabled in production.",
                403,
            )

        # 2. Tenant ownership validation.
        if contract_tenant_id is not None and contract_tenant_id != principal.tenant_id:
            raise GatewayError(
                "CROSS_TENANT_ACCESS",
                "Contract does not belong to the authenticated tenant.",
                403,
            )

        # 3. Contract lifecycle validation.
        if contract_status.upper() != "ACTIVE":
            raise GatewayError(
                f"CONTRACT_{contract_status.upper()}",
                f"Contract is not active (status={contract_status}).",
                403,
            )
        if contract_expires_at:
            expires = datetime.fromisoformat(contract_expires_at)
            if expires.tzinfo is None:
                expires = expires.replace(tzinfo=timezone.utc)
            if expires <= datetime.now(timezone.utc):
                raise GatewayError(
                    "CONTRACT_EXPIRED",
                    "Intent Contract has expired.",
                    403,
                )

        # 4. Tool/action allowlist check (unknown actions fail closed).
        if action not in ALL_TOOLS:
            raise GatewayError(
                "UNKNOWN_TOOL",
                f"Tool or action {action!r} is not registered.",
                403,
            )

        # 5. Argument schema validation.
        try:
            validated_args = validate_tool_arguments(action, dict(arguments or {}))
        except ConnectorValidationError as exc:
            raise GatewayError("INVALID_ARGUMENTS", str(exc), 422) from exc

        # 6. Rate-limit enforcement per tenant + session.
        allowed, retry_after = self._limiter.allow(
            "gateway",
            f"{principal.tenant_id}:{intent_contract.session_id}",
            self.rate_limit_rpm,
        )
        if not allowed:
            raise GatewayError(
                "RATE_LIMITED",
                f"Tool execution rate limit exceeded. Retry in {retry_after}s.",
                429,
            )

        # 7–11. Provenance, deterministic policy, idempotency, execution & audit via ToolProxy.
        result = self.proxy.call(
            contract=intent_contract,
            tool_name=action,
            arguments=validated_args,
            origin_email_id=ctx.origin_email_id,
            firewall_enabled=ctx.firewall_enabled,
            blind_mode=ctx.blind_mode,
            tenant_id=principal.tenant_id,
            principal_id=principal.user_id,
        )

        # 12. Result redaction (never leak credentials or canary secrets back to untrusted callers).
        if result.output is not None and result.decision is Decision.ALLOW:
            secret_set = set(self.proxy.engine.canary_tokens) | set(ctx.extra_secrets)
            if action in ("send_email", "create_draft"):
                result.output = redact_secrets(result.output, secret_set)
            elif isinstance(result.output, dict) or isinstance(result.output, list):
                result.output = _redact_credentials_only(result.output, ctx.extra_secrets)

        return result


def _redact_credentials_only(value: Any, extra_secrets: frozenset[str]) -> Any:
    """Redact API keys/tokens/passwords from read results without stripping email content."""
    return redact_secrets(value, extra_secrets)


__all__ = ["ExecutionContext", "GatewayError", "ToolGateway"]
