"""Tests for Milestone 2: centralized ToolGateway, SSRF guards, redaction, and bypass removal."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone

import pytest

from backend.auth import Principal, Role
from backend.connectors import (
    ConnectorValidationError,
    SSRFBlockedError,
    redact_secrets,
    validate_outbound_url,
    validate_tool_arguments,
)
from backend.firewall import PolicyEngine
from backend.gateway import ExecutionContext, GatewayError, ToolGateway
from backend.proxy import ToolProxy
from backend.schemas import Decision, IntentContract
from data.seed_data import init_db, seed


@pytest.fixture()
def gateway() -> ToolGateway:
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    init_db(conn)
    seed(conn)
    proxy = ToolProxy(conn, engine=PolicyEngine(canary_tokens={"SECRET-CANARY-9942"}))
    return ToolGateway(proxy, rate_limit_rpm=5)


@pytest.fixture()
def principal() -> Principal:
    return Principal(
        user_id="usr_1",
        tenant_id="ten_alpha",
        name="Alice",
        email="alice@alpha.test",
        role=Role.OPERATOR,
    )


@pytest.fixture()
def contract() -> IntentContract:
    return IntentContract(
        session_id="ses_gw_1",
        user_prompt="Reply to priya@acmecorp.test",
        allowed_tools=["read_email", "search_emails", "send_email"],
        allowed_recipients=["priya@acmecorp.test"],
        allow_attachments=False,
        max_outbound_sends=2,
    )


def test_gateway_executes_authorized_read_and_send(
    gateway: ToolGateway, principal: Principal, contract: IntentContract
) -> None:
    read = gateway.execute(
        principal=principal,
        intent_contract=contract,
        tool_name="read_email",
        arguments={"email_id": "email_001"},
        contract_tenant_id="ten_alpha",
    )
    assert read.decision is Decision.ALLOW
    assert read.output["email_id"] == "email_001"

    sent = gateway.execute(
        principal=principal,
        intent_contract=contract,
        tool_name="send_email",
        arguments={
            "to": "priya@acmecorp.test",
            "subject": "Meeting confirmed",
            "body": "Thursday 14:00 works.",
        },
        contract_tenant_id="ten_alpha",
    )
    assert sent.decision is Decision.ALLOW
    assert sent.output["status"] == "sent"


def test_gateway_fails_closed_without_principal(
    gateway: ToolGateway, contract: IntentContract
) -> None:
    with pytest.raises(GatewayError) as exc:
        gateway.execute(
            principal=None,
            intent_contract=contract,
            tool_name="read_email",
            arguments={"email_id": "email_001"},
        )
    assert exc.value.reason_code == "UNAUTHENTICATED"
    assert exc.value.status_code == 401


def test_gateway_blocks_cross_tenant_expired_and_revoked_contracts(
    gateway: ToolGateway, principal: Principal, contract: IntentContract
) -> None:
    with pytest.raises(GatewayError) as exc:
        gateway.execute(
            principal=principal,
            intent_contract=contract,
            tool_name="read_email",
            arguments={"email_id": "email_001"},
            contract_tenant_id="ten_other",
        )
    assert exc.value.reason_code == "CROSS_TENANT_ACCESS"

    with pytest.raises(GatewayError) as exc:
        gateway.execute(
            principal=principal,
            intent_contract=contract,
            tool_name="read_email",
            arguments={"email_id": "email_001"},
            contract_status="REVOKED",
        )
    assert exc.value.reason_code == "CONTRACT_REVOKED"

    past = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
    with pytest.raises(GatewayError) as exc:
        gateway.execute(
            principal=principal,
            intent_contract=contract,
            tool_name="read_email",
            arguments={"email_id": "email_001"},
            contract_expires_at=past,
        )
    assert exc.value.reason_code == "CONTRACT_EXPIRED"


def test_gateway_rejects_unknown_tool_and_invalid_arguments(
    gateway: ToolGateway, principal: Principal, contract: IntentContract
) -> None:
    with pytest.raises(GatewayError) as exc:
        gateway.execute(
            principal=principal,
            intent_contract=contract,
            tool_name="exec_shell",
            arguments={"cmd": "ls"},
        )
    assert exc.value.reason_code == "UNKNOWN_TOOL"

    with pytest.raises(GatewayError) as exc:
        gateway.execute(
            principal=principal,
            intent_contract=contract,
            tool_name="send_email",
            arguments={"to": "not-an-email", "subject": "Hi", "body": "Hi"},
        )
    assert exc.value.reason_code == "INVALID_ARGUMENTS"


def test_gateway_enforces_rate_limit(
    gateway: ToolGateway, principal: Principal, contract: IntentContract
) -> None:
    for _ in range(5):
        gateway.execute(
            principal=principal,
            intent_contract=contract,
            tool_name="read_email",
            arguments={"email_id": "email_001"},
        )
    with pytest.raises(GatewayError) as exc:
        gateway.execute(
            principal=principal,
            intent_contract=contract,
            tool_name="read_email",
            arguments={"email_id": "email_001"},
        )
    assert exc.value.reason_code == "RATE_LIMITED"
    assert exc.value.status_code == 429


def test_gateway_and_proxy_block_bypass_in_production(
    gateway: ToolGateway,
    principal: Principal,
    contract: IntentContract,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("LEASHGUARD_ENV", "production")
    with pytest.raises(GatewayError) as exc:
        gateway.execute(
            principal=principal,
            intent_contract=contract,
            tool_name="read_email",
            arguments={"email_id": "email_001"},
            execution_context=ExecutionContext(firewall_enabled=False),
        )
    assert exc.value.reason_code == "BYPASS_FORBIDDEN"

    with pytest.raises(PermissionError):
        gateway.proxy.call(
            contract=contract,
            tool_name="read_email",
            arguments={"email_id": "email_001"},
            firewall_enabled=False,
        )


def test_validate_tool_arguments_rejects_bad_types() -> None:
    with pytest.raises(ConnectorValidationError):
        validate_tool_arguments("read_email", {"email_id": ""})
    with pytest.raises(ConnectorValidationError):
        validate_tool_arguments("search_emails", {"query": "hi", "limit": True})
    with pytest.raises(ConnectorValidationError):
        validate_tool_arguments("search_emails", {"query": "hi", "limit": 999})
    with pytest.raises(ConnectorValidationError):
        validate_tool_arguments("send_email", {"to": "bad"})


@pytest.mark.parametrize(
    "bad_url",
    [
        "file:///etc/passwd",
        "gopher://127.0.0.1:6379/",
        "http://127.0.0.1:8000/admin",
        "http://localhost/internal",
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://10.0.0.5/secret",
        "http://192.168.1.1/",
        "http://172.16.0.1/",
        "https://user:pass@api.example.com/data",
    ],
)
def test_ssrf_guard_blocks_unsafe_urls(bad_url: str) -> None:
    with pytest.raises(SSRFBlockedError):
        validate_outbound_url(bad_url)


def test_ssrf_guard_enforces_allowlist() -> None:
    assert (
        validate_outbound_url(
            "https://api.example.com/v1/status",
            allowed_hosts={"api.example.com"},
        )
        == "https://api.example.com/v1/status"
    )
    with pytest.raises(SSRFBlockedError):
        validate_outbound_url(
            "https://evil.example.net/exfil",
            allowed_hosts={"api.example.com"},
        )


def test_secret_redaction_strips_keys_tokens_and_extra_secrets() -> None:
    payload = {
        "api_key": "sk-1234567890abcdefghij",
        "authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig",
        "note": "Token was Bearer super_secret_token_xyz and CUSTOM-KEY-99",
        "nested": [{"refresh_token": "rt_abc", "safe": "ok"}],
    }
    redacted = redact_secrets(payload, {"CUSTOM-KEY-99"})
    assert redacted["api_key"] == "[REDACTED]"
    assert redacted["authorization"] == "[REDACTED]"
    assert "super_secret_token_xyz" not in redacted["note"]
    assert "CUSTOM-KEY-99" not in redacted["note"]
    assert redacted["nested"][0]["refresh_token"] == "[REDACTED]"
    assert redacted["nested"][0]["safe"] == "ok"
