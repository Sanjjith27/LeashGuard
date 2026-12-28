"""Connector interface, argument validation, SSRF protection, and secret redaction.

Every external tool integration should implement ``ToolConnector`` so the
``ToolGateway`` can validate arguments, enforce least-privilege credentials,
and redact sensitive output consistently before returning anything to an agent.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$")
_SENSITIVE_KEY_RE = re.compile(
    r"(?:password|passwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|"
    r"auth(?:orization)?|cookie|session[_-]?token|private[_-]?key|credential)",
    re.IGNORECASE,
)
_SECRET_VALUE_PATTERNS = (
    re.compile(r"(?i)bearer\s+[A-Za-z0-9\-._~+/]+=*"),
    re.compile(r"\bsk-[A-Za-z0-9\-_]{16,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z\-_]{20,}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgho_[A-Za-z0-9]{20,}\b"),
)

_BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "metadata.google.internal",
        "metadata.internal",
        "instance-data",
    }
)


class ConnectorValidationError(ValueError):
    """Raised when tool/connector arguments or target URLs fail validation."""


class SSRFBlockedError(ConnectorValidationError):
    """Raised when an outbound URL targets a prohibited scheme, host, or IP."""


@dataclass(frozen=True)
class ConnectorContext:
    """Trusted context passed to a connector after gateway authorization."""

    tenant_id: str
    principal_id: str | None
    session_id: str
    correlation_id: str = ""
    timeout_seconds: float = 10.0


class ToolConnector(ABC):
    """Consistent interface implemented by authorized tool connectors."""

    name: str

    @abstractmethod
    def validate_arguments(self, action: str, arguments: dict[str, Any]) -> dict[str, Any]:
        """Validate and normalize action arguments, raising ``ConnectorValidationError``."""

    @abstractmethod
    def execute(
        self, action: str, arguments: dict[str, Any], context: ConnectorContext
    ) -> dict[str, Any]:
        """Execute a pre-authorized action with validated arguments."""


def validate_tool_arguments(tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    """Validate structured arguments for LeashGuard's mailbox tool actions."""
    if not isinstance(arguments, dict):
        raise ConnectorValidationError("Tool arguments must be a JSON object.")

    if tool_name == "read_email":
        email_id = arguments.get("email_id")
        if not isinstance(email_id, str) or not email_id.strip():
            raise ConnectorValidationError("read_email requires a non-empty string 'email_id'.")
        if len(email_id) > 256:
            raise ConnectorValidationError("read_email 'email_id' exceeds maximum length.")
        return {**arguments, "email_id": email_id.strip()}

    if tool_name == "search_emails":
        query = arguments.get("query", "")
        if not isinstance(query, str):
            raise ConnectorValidationError("search_emails 'query' must be a string.")
        if len(query) > 500:
            raise ConnectorValidationError("search_emails 'query' exceeds maximum length.")
        limit = arguments.get("limit", 5)
        if not isinstance(limit, int) or isinstance(limit, bool) or not (1 <= limit <= 50):
            raise ConnectorValidationError("search_emails 'limit' must be an integer 1..50.")
        return {**arguments, "query": query, "limit": limit}

    if tool_name in ("send_email", "create_draft"):
        recipient = str(arguments.get("to") or arguments.get("recipient") or "").strip().lower()
        if not recipient or not _EMAIL_RE.match(recipient):
            raise ConnectorValidationError(f"{tool_name} requires a valid recipient email address.")
        subject = arguments.get("subject", "")
        body = arguments.get("body", "")
        if not isinstance(subject, str) or len(subject) > 500:
            raise ConnectorValidationError(f"{tool_name} 'subject' must be a string <= 500 chars.")
        if not isinstance(body, str) or len(body) > 100_000:
            raise ConnectorValidationError(f"{tool_name} 'body' must be a string <= 100000 chars.")
        return {**arguments, "to": recipient, "subject": subject, "body": body}

    if tool_name == "delete_email":
        email_id = arguments.get("email_id")
        if not isinstance(email_id, str) or not email_id.strip():
            raise ConnectorValidationError("delete_email requires a non-empty string 'email_id'.")
        return {**arguments, "email_id": email_id.strip()}

    raise ConnectorValidationError(f"Unknown tool action: {tool_name}")


def _is_forbidden_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def validate_outbound_url(
    url: str,
    *,
    allowed_hosts: set[str] | frozenset[str] | None = None,
    resolve_dns: bool = False,
) -> str:
    """Validate an external HTTP(S) URL against SSRF risks.

    Blocks non-HTTP(S) schemes, embedded credentials, localhost/metadata names,
    private/loopback/link-local IP addresses, and hosts outside an explicit
    allowlist (when supplied).
    """
    if not isinstance(url, str) or not url.strip():
        raise SSRFBlockedError("URL must be a non-empty string.")
    clean = url.strip()
    parsed = urlparse(clean)
    if parsed.scheme.lower() not in ("http", "https"):
        raise SSRFBlockedError(f"Unsupported URL scheme: {parsed.scheme!r}")
    if parsed.username or parsed.password:
        raise SSRFBlockedError("URLs containing embedded credentials are not allowed.")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise SSRFBlockedError("URL must include a hostname.")
    if host in _BLOCKED_HOSTNAMES or host.endswith(".local") or host.endswith(".internal"):
        raise SSRFBlockedError(f"Blocked internal/metadata host: {host}")

    if allowed_hosts is not None:
        normalized_allow = {item.strip().lower() for item in allowed_hosts if item.strip()}
        if host not in normalized_allow:
            raise SSRFBlockedError(f"Host {host!r} is not in the destination allowlist.")

    # Direct IP literal check.
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None and _is_forbidden_ip(ip):
        raise SSRFBlockedError(f"Blocked non-public IP address: {host}")

    if resolve_dns and ip is None:
        try:
            infos = socket.getaddrinfo(host, parsed.port or 443, proto=socket.IPPROTO_TCP)
        except OSError as exc:
            raise SSRFBlockedError(f"Could not resolve host {host!r}.") from exc
        for info in infos:
            addr = info[4][0]
            try:
                resolved_ip = ipaddress.ip_address(addr)
            except ValueError:
                continue
            if _is_forbidden_ip(resolved_ip):
                raise SSRFBlockedError(f"Host {host!r} resolves to blocked IP {addr}.")

    return clean


def redact_secrets(value: Any, extra_secrets: set[str] | frozenset[str] = frozenset()) -> Any:
    """Recursively redact sensitive keys, token patterns, and known secrets."""
    if isinstance(value, dict):
        redacted: dict[Any, Any] = {}
        for key, item in value.items():
            if isinstance(key, str) and _SENSITIVE_KEY_RE.search(key):
                redacted[key] = "[REDACTED]"
            else:
                redacted[key] = redact_secrets(item, extra_secrets)
        return redacted
    if isinstance(value, list):
        return [redact_secrets(item, extra_secrets) for item in value]
    if isinstance(value, tuple):
        return tuple(redact_secrets(item, extra_secrets) for item in value)
    if isinstance(value, str):
        text = value
        for secret in extra_secrets:
            if secret and len(secret) >= 4:
                text = text.replace(secret, "[REDACTED]")
        for pattern in _SECRET_VALUE_PATTERNS:
            text = pattern.sub("[REDACTED]", text)
        return text
    return value


__all__ = [
    "ConnectorContext",
    "ConnectorValidationError",
    "SSRFBlockedError",
    "ToolConnector",
    "redact_secrets",
    "validate_outbound_url",
    "validate_tool_arguments",
]
