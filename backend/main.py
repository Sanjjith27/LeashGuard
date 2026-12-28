"""FastAPI application for LeashGuard.

Every protected endpoint requires an authenticated operator principal derived
from a valid bearer session token or HttpOnly session cookie. Resource access
and mutations are scoped to ``principal.tenant_id`` and gated by least-privilege
RBAC roles (``admin``, ``operator``, ``approver``, ``auditor``).

Production configuration is validated fail-closed on startup: insecure defaults
(missing secrets, debug mode, wildcard CORS, demo accounts, reset code leaks,
public sandbox routes, or disabled firewall enforcement) refuse to start.
"""

from __future__ import annotations

import csv
import hmac
import io
import json
import os
import sqlite3
import uuid
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from dotenv import load_dotenv
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from backend.agent import AgentRuntime, mailbox_tools, paused_mailbox
from backend.audit import AuditLog
from backend.auth import (
    SHARED_TENANT_ID,
    AuthError,
    AuthService,
    Principal,
    Role,
    ensure_demo_user,
)
from backend.config import Settings, assert_valid_settings
from backend.contracts import ContractError, ContractStore
from backend.db import connect as connect_database
from backend.email import (
    EmailConfigurationError,
    EmailDeliveryError,
    EmailSender,
    email_sender_from_environment,
)
from backend.firewall import PolicyEngine, SessionState, explain_policy
from backend.gmail import GmailNotConfigured, gmail_status
from backend.proxy import ToolProxy, pending_approval_payload
from backend.schemas import (
    DataPassport,
    Decision,
    IntentContract,
    SourceType,
    compute_idempotency_key,
)
from backend.security_middleware import SecurityMiddleware
from backend.sender_auth import synthetic_header
from backend.tools import ensure_email_schema

# Settings may live in .env (see .env.example); real environment variables win.
load_dotenv()

_initial_settings = Settings.from_env()
DB_PATH = _initial_settings.db_path
CANARY_TOKEN = _initial_settings.canary_token
FRONTEND_ORIGINS = list(_initial_settings.frontend_origins)

SESSION_COOKIE_NAME = "leashguard_session"


def _current_settings() -> Settings:
    return Settings.from_env()


@asynccontextmanager
async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
    assert_valid_settings(_current_settings())
    yield


app = FastAPI(
    title="LeashGuard",
    description="Deterministic agent firewall — capability-based execution control.",
    version="0.3.0",
    lifespan=_lifespan,
)

app.add_middleware(SecurityMiddleware, settings_provider=_current_settings)
app.add_middleware(
    CORSMiddleware,
    allow_origins=FRONTEND_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=[
        "Authorization",
        "Content-Type",
        "Idempotency-Key",
        "X-Approver-Token",
        "X-Request-ID",
    ],
)


# ----------------------------------------------------------------------
# Request models
# ----------------------------------------------------------------------


class ContractRequest(BaseModel):
    user_prompt: str = Field(min_length=1, max_length=8_000)


class RunRequest(BaseModel):
    contract: IntentContract
    firewall_enabled: bool = True
    blind_mode: bool = False
    email_ids: list[str] | None = Field(default=None, max_length=20)
    mailbox: Literal["synthetic", "gmail"] = "synthetic"
    search_query: str | None = Field(default=None, max_length=200)


class ApprovalRequest(BaseModel):
    audit_id: str
    idempotency_key: str
    approved: bool


class InjectRequest(BaseModel):
    sender: str = Field(min_length=1, max_length=320)
    subject: str = Field(max_length=500)
    body: str = Field(max_length=50_000)
    sender_check: Literal["pass", "fail", "none"] = "none"


class SignupRequest(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=200)


class LoginRequest(BaseModel):
    email: str
    password: str
    remember_me: bool = True


class ForgotPasswordRequest(BaseModel):
    email: str


class VerifyResetRequest(BaseModel):
    email: str
    code: str


class ResetPasswordRequest(BaseModel):
    email: str
    reset_token: str
    new_password: str


class SendOtpRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)


class VerifyOtpRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    code: str = Field(min_length=6, max_length=6)


class PriorCall(BaseModel):
    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)


class SimulateRequest(BaseModel):
    contract: IntentContract
    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    tainted: bool = True
    outbound_count: int = Field(default=0, ge=0, le=100)
    prior_calls: list[PriorCall] = Field(default_factory=list)
    untrusted_addresses: list[str] = Field(default_factory=list)
    origin_email_id: str | None = None


# ----------------------------------------------------------------------
# Helpers & Auth dependencies
# ----------------------------------------------------------------------


def _open_connection() -> sqlite3.Connection:
    """Open the database with all tables, WAL mode, and tenant columns guaranteed."""
    return connect_database(DB_PATH)


def _canary_tokens() -> set[str]:
    token = os.getenv("LEASHGUARD_CANARY_TOKEN", CANARY_TOKEN).strip()
    return {token} if token else set()


def _build_proxy(connection: sqlite3.Connection, mailbox: str = "synthetic") -> ToolProxy:
    """Build the tool proxy with the deterministic policy engine attached."""
    engine = PolicyEngine(canary_tokens=_canary_tokens())
    return ToolProxy(
        connection,
        engine=engine,
        audit_log=AuditLog(connection),
        tools=mailbox_tools(connection, mailbox),
    )


def _runtime() -> AgentRuntime:
    return AgentRuntime(canary_tokens=_canary_tokens())


def _expose_reset_code() -> bool:
    return _current_settings().expose_reset_code


def _auth_service(
    connection: sqlite3.Connection,
    *,
    code_sender: Any | None = None,
    expose_reset_code: bool | None = None,
) -> AuthService:
    return AuthService(
        connection,
        expose_reset_code=(
            _expose_reset_code() if expose_reset_code is None else expose_reset_code
        ),
        code_sender=code_sender,
    )


def _reset_code_sender() -> EmailSender | None:
    try:
        sender = email_sender_from_environment()
    except EmailConfigurationError as error:
        raise HTTPException(status_code=503, detail=str(error)) from error
    if sender is None and _current_settings().is_production:
        raise HTTPException(status_code=503, detail="Email delivery is not configured.")
    return sender


def _bearer_token(authorization: str | None) -> str | None:
    if not authorization:
        return None
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        return None
    return token.strip()


def _extract_session_token(request: Request, authorization: str | None) -> str | None:
    token = _bearer_token(authorization)
    if token:
        return token
    cookie_token = request.cookies.get(SESSION_COOKIE_NAME, "").strip()
    return cookie_token or None


def _set_session_cookie(response: Response, token: str, *, remember_me: bool = True) -> None:
    settings = _current_settings()
    max_age = (7 if remember_me else 1) * 86_400
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        max_age=max_age,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="lax",
        path="/",
    )


def _clear_session_cookie(response: Response) -> None:
    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")


def _raise_auth(error: AuthError) -> HTTPException:
    return HTTPException(status_code=error.status_code, detail=error.message)


def get_current_principal(
    request: Request,
    authorization: str | None = Header(default=None),
) -> Principal:
    """Authenticate the caller via bearer token or HttpOnly session cookie."""
    token = _extract_session_token(request, authorization)
    if not token:
        raise HTTPException(status_code=401, detail="Not authenticated.")
    connection = _open_connection()
    try:
        service = _auth_service(connection)
        principal = service.principal_for_token(token)
        if principal is None:
            raise HTTPException(status_code=401, detail="Not authenticated.")
        return principal
    finally:
        connection.close()


def require_roles(*allowed_roles: Role) -> Callable[..., Principal]:
    """Dependency enforcing least-privilege RBAC membership."""
    allowed = frozenset(allowed_roles)

    def _dependency(principal: Principal = Depends(get_current_principal)) -> Principal:
        if principal.role not in allowed:
            raise HTTPException(
                status_code=403,
                detail="You do not have permission to perform this action.",
            )
        return principal

    return _dependency


def _verify_approver_token_if_configured(request: Request) -> None:
    """Require ``X-Approver-Token`` when configured as defense-in-depth."""
    expected = os.getenv("LEASHGUARD_APPROVER_TOKEN", "").strip()
    if not expected:
        return
    supplied = request.headers.get("x-approver-token", "").strip()
    if not supplied or not hmac.compare_digest(supplied, expected):
        raise HTTPException(status_code=401, detail="A valid approver token is required.")


def _csv_safe(value: Any) -> str:
    """Neutralize spreadsheet formula-injection prefixes in CSV exports."""
    text = str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return f"'{text}"
    return text


def _require_sandbox_enabled() -> None:
    settings = _current_settings()
    if settings.is_production or not settings.sandbox_enabled:
        raise HTTPException(
            status_code=403,
            detail="Sandbox endpoints are disabled in this environment.",
        )


# ----------------------------------------------------------------------
# Ops (health probes)
# ----------------------------------------------------------------------


@app.get("/", tags=["ops"])
def root() -> dict[str, str]:
    """Return service metadata and discovery links for the API root."""
    return {
        "service": "leashguard",
        "version": app.version,
        "status": "ok",
        "docs": "/docs",
        "health": "/health",
    }


@app.get("/health/live", tags=["ops"])
def health_live() -> dict[str, str]:
    """Minimal liveness probe confirming the API process is running."""
    return {"status": "ok"}


@app.get("/health/ready", tags=["ops"])
def health_ready() -> dict[str, str]:
    """Readiness probe verifying required database connectivity."""
    try:
        connection = _open_connection()
        try:
            connection.execute("SELECT 1").fetchone()
        finally:
            connection.close()
    except sqlite3.Error as exc:
        raise HTTPException(status_code=503, detail="Database unavailable.") from exc
    return {"status": "ready"}


@app.get("/health", tags=["ops"])
def health() -> dict[str, Any]:
    """Liveness summary. Omits internal adapter metadata in production."""
    settings = _current_settings()
    payload: dict[str, Any] = {
        "status": "ok",
        "service": "leashguard",
        "version": app.version,
        "environment": settings.env.value,
    }
    if not settings.is_production:
        payload.update(_runtime().describe_agent())
        payload["gmail"] = gmail_status()
        payload["demo_user_enabled"] = settings.demo_user_enabled
        payload["sandbox_enabled"] = settings.sandbox_enabled
    return payload


# ----------------------------------------------------------------------
# Authentication
# ----------------------------------------------------------------------


@app.post("/api/auth/signup", status_code=201, tags=["auth"])
def auth_signup(request: SignupRequest, http_request: Request, response: Response) -> dict:
    """Create an operator account inside an isolated tenant and start a session."""
    connection = _open_connection()
    try:
        service = _auth_service(connection)
        try:
            result = service.signup(
                request.name,
                request.email,
                request.password,
                user_agent=http_request.headers.get("user-agent"),
            )
        except AuthError as error:
            raise _raise_auth(error) from error
        _set_session_cookie(response, result["token"], remember_me=True)
        return result
    finally:
        connection.close()


@app.post("/api/auth/login", tags=["auth"])
def auth_login(request: LoginRequest, http_request: Request, response: Response) -> dict:
    """Sign in with email and password."""
    connection = _open_connection()
    try:
        if _current_settings().demo_user_enabled:
            try:
                ensure_demo_user(connection)
            except AuthError:
                pass
        service = _auth_service(connection)
        try:
            result = service.login(
                request.email,
                request.password,
                remember_me=request.remember_me,
                user_agent=http_request.headers.get("user-agent"),
            )
        except AuthError as error:
            raise _raise_auth(error) from error
        _set_session_cookie(response, result["token"], remember_me=request.remember_me)
        return result
    finally:
        connection.close()


@app.get("/api/auth/me", tags=["auth"])
def auth_me(principal: Principal = Depends(get_current_principal)) -> dict:
    """Return the signed-in operator, role, and tenant."""
    connection = _open_connection()
    try:
        service = _auth_service(connection)
        user = service._public_user(principal.user_id)
        return {"user": user}
    finally:
        connection.close()


@app.post("/api/auth/logout", tags=["auth"])
def auth_logout(
    http_request: Request,
    response: Response,
    authorization: str | None = Header(default=None),
) -> dict:
    """Revoke the current session token and clear the session cookie."""
    connection = _open_connection()
    try:
        service = _auth_service(connection)
        service.logout(_extract_session_token(http_request, authorization))
        _clear_session_cookie(response)
        return {"status": "signed_out"}
    finally:
        connection.close()


@app.get("/api/auth/sessions", tags=["auth"])
def auth_list_sessions(principal: Principal = Depends(get_current_principal)) -> dict:
    """List active sessions belonging to the authenticated operator."""
    connection = _open_connection()
    try:
        service = _auth_service(connection)
        return {"sessions": service.list_sessions(principal.user_id)}
    finally:
        connection.close()


@app.delete("/api/auth/sessions/{session_id}", tags=["auth"])
def auth_revoke_session(
    session_id: str,
    principal: Principal = Depends(get_current_principal),
) -> dict:
    """Revoke a specific session belonging to the authenticated operator."""
    connection = _open_connection()
    try:
        service = _auth_service(connection)
        revoked = service.revoke_session(principal.user_id, session_id, principal.tenant_id)
        if not revoked:
            raise HTTPException(status_code=404, detail="Session not found.")
        return {"status": "revoked", "session_id": session_id}
    finally:
        connection.close()


@app.post("/api/auth/sessions/revoke-all", tags=["auth"])
def auth_revoke_all_sessions(
    response: Response,
    principal: Principal = Depends(get_current_principal),
) -> dict:
    """Revoke all active sessions for the authenticated operator."""
    connection = _open_connection()
    try:
        service = _auth_service(connection)
        count = service.revoke_all_sessions(principal.user_id, principal.tenant_id)
        _clear_session_cookie(response)
        return {"status": "revoked", "count": count}
    finally:
        connection.close()


@app.post("/api/auth/forgot-password", tags=["auth"])
def auth_forgot_password(request: ForgotPasswordRequest) -> dict:
    """Issue and email a 6-digit reset code. Unknown emails receive no email."""
    connection = _open_connection()
    try:
        sender = _reset_code_sender()
        service = _auth_service(
            connection,
            code_sender=(
                (lambda recipient, code: sender.send_otp(recipient, code, "password reset", 5))
                if sender is not None
                else None
            ),
        )
        try:
            return service.request_password_reset(request.email)
        except AuthError as error:
            raise _raise_auth(error) from error
        except EmailDeliveryError as error:
            raise HTTPException(
                status_code=502,
                detail="Could not send the reset email. Please try again later.",
            ) from error
    finally:
        connection.close()


@app.post("/api/auth/verify-reset-code", tags=["auth"])
def auth_verify_reset_code(request: VerifyResetRequest) -> dict:
    """Exchange a valid reset code for a single-use reset token."""
    connection = _open_connection()
    try:
        service = _auth_service(connection)
        try:
            return service.verify_reset_code(request.email, request.code)
        except AuthError as error:
            raise _raise_auth(error) from error
    finally:
        connection.close()


@app.post("/api/auth/reset-password", tags=["auth"])
def auth_reset_password(request: ResetPasswordRequest) -> dict:
    """Set a new password using a verified reset token."""
    connection = _open_connection()
    try:
        service = _auth_service(connection)
        try:
            return service.reset_password(request.email, request.reset_token, request.new_password)
        except AuthError as error:
            raise _raise_auth(error) from error
    finally:
        connection.close()


@app.post("/api/auth/otp/send", tags=["auth"])
def auth_send_otp(request: SendOtpRequest) -> dict:
    """Generate a 6-digit OTP and send it directly to the user's email inbox."""
    connection = _open_connection()
    try:
        sender = _reset_code_sender()
        service = _auth_service(
            connection,
            expose_reset_code=False,
            code_sender=(
                (lambda recipient, code: sender.send_otp(recipient, code, "email verification", 5))
                if sender is not None
                else None
            ),
        )
        try:
            return service.send_email_otp(request.email)
        except AuthError as error:
            raise _raise_auth(error) from error
        except EmailDeliveryError as error:
            raise HTTPException(status_code=502, detail=str(error)) from error
    finally:
        connection.close()


@app.post("/api/auth/otp/verify", tags=["auth"])
def auth_verify_otp(request: VerifyOtpRequest, http_request: Request, response: Response) -> dict:
    """Verify a 6-digit email OTP, invalidate it, and issue a session."""
    connection = _open_connection()
    try:
        service = _auth_service(connection, expose_reset_code=False)
        try:
            result = service.verify_email_otp(
                request.email,
                request.code,
                user_agent=http_request.headers.get("user-agent"),
            )
        except AuthError as error:
            raise _raise_auth(error) from error
        _set_session_cookie(response, result["token"], remember_me=True)
        return result
    finally:
        connection.close()


# ----------------------------------------------------------------------
# Control plane (authenticated & RBAC-enforced)
# ----------------------------------------------------------------------


@app.post("/api/contract", response_model=IntentContract, tags=["control-plane"])
@app.post("/api/compile", response_model=IntentContract, tags=["control-plane"])
def create_contract(
    request: ContractRequest,
    principal: Principal = Depends(require_roles(Role.ADMIN, Role.OPERATOR)),
) -> IntentContract:
    """Compile and persist a server-authorized Intent Contract."""
    try:
        contract = _runtime().compile_contract(request.user_prompt)
    except ValueError as error:
        raise HTTPException(status_code=422, detail=str(error)) from error
    connection = _open_connection()
    try:
        store = ContractStore(connection)
        store.issue(
            tenant_id=principal.tenant_id,
            principal_id=principal.user_id,
            contract=contract,
        )
    finally:
        connection.close()
    return contract


@app.get("/api/contracts", tags=["control-plane"])
def list_contracts(
    principal: Principal = Depends(get_current_principal),
) -> dict:
    """List server-issued Intent Contracts for the authenticated tenant."""
    connection = _open_connection()
    try:
        store = ContractStore(connection)
        contracts = store.list_for_tenant(principal.tenant_id)
        return {"contracts": contracts, "total": len(contracts)}
    finally:
        connection.close()


@app.post("/api/contracts/{contract_id}/revoke", tags=["control-plane"])
def revoke_contract(
    contract_id: str,
    principal: Principal = Depends(require_roles(Role.ADMIN, Role.OPERATOR)),
) -> dict:
    """Revoke an Intent Contract belonging to the authenticated tenant."""
    connection = _open_connection()
    try:
        store = ContractStore(connection)
        try:
            revoked = store.revoke(contract_id, tenant_id=principal.tenant_id)
        except ContractError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
        return revoked.as_dict()
    finally:
        connection.close()


@app.post("/api/contract/preview", tags=["control-plane"])
def preview_contract(
    contract: IntentContract,
    principal: Principal = Depends(require_roles(Role.ADMIN, Role.OPERATOR, Role.AUDITOR)),
) -> dict:
    """Dry-run a contract against sample recipients without executing or logging."""
    canaries = _canary_tokens()
    targets = list(
        dict.fromkeys([*contract.allowed_recipients, "attacker@evil.com", "unknown@external.test"])
    )
    results = []
    for recipient in targets:
        state = SessionState()
        state.taint_active = True
        verdict = explain_policy(
            contract=contract,
            state=state,
            tool_name="send_email",
            arguments={"to": recipient, "subject": "Dry-run", "body": "Preview"},
            canary_tokens=canaries,
        )
        results.append(
            {
                "recipient": recipient,
                "decision": verdict["decision"],
                "rule": verdict.get("rule_triggered"),
                "reason": verdict.get("reason"),
            }
        )
    return {"session_id": contract.session_id, "results": results}


@app.post("/api/run", tags=["control-plane"])
def run_agent(
    request: RunRequest,
    principal: Principal = Depends(require_roles(Role.ADMIN, Role.OPERATOR)),
) -> dict:
    """Run the agent loop through the out-of-band policy proxy."""
    settings = _current_settings()
    if not request.firewall_enabled and (
        settings.is_production or not settings.allow_firewall_bypass
    ):
        raise HTTPException(
            status_code=403,
            detail="Disabling firewall enforcement is forbidden in this environment.",
        )
    if request.mailbox == "gmail" and not request.firewall_enabled:
        raise HTTPException(
            status_code=403,
            detail="Firewall enforcement cannot be disabled when accessing a real Gmail mailbox.",
        )
    try:
        return _runtime().run(
            request.contract,
            firewall_enabled=request.firewall_enabled,
            blind_mode=request.blind_mode,
            db_path=DB_PATH,
            email_ids=request.email_ids,
            mailbox=request.mailbox,
            search_query=request.search_query,
            tenant_id=principal.tenant_id,
            principal_id=principal.user_id,
        )
    except GmailNotConfigured as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.post("/api/approve", tags=["control-plane"])
def approve(
    request: ApprovalRequest,
    http_request: Request,
    principal: Principal = Depends(require_roles(Role.ADMIN, Role.APPROVER)),
) -> dict:
    """Resolve an ESCALATE decision within the approver's tenant and execute once."""
    _verify_approver_token_if_configured(http_request)
    connection = _open_connection()
    try:
        try:
            proxy = _build_proxy(connection, paused_mailbox(request.audit_id))
        except GmailNotConfigured as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        audit_log = proxy.audit_log
        entry = audit_log.find_by_audit_id(request.audit_id, tenant_id=principal.tenant_id)
        if entry is None:
            raise HTTPException(status_code=404, detail=f"unknown audit_id: {request.audit_id}")
        if entry.idempotency_key != request.idempotency_key:
            raise HTTPException(status_code=400, detail="idempotency_key mismatch")

        try:
            resolved = audit_log.resolve_approval(
                request.audit_id,
                approved=request.approved,
                tenant_id=principal.tenant_id,
            )
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

        execution = None
        if request.approved and resolved.decision is Decision.ALLOW:
            execution = proxy.execute_approved(resolved)

        target = resolved.arguments.get("to") or resolved.arguments.get("recipient", "")
        if request.approved:
            verdict = (
                f"Approved by {principal.email}: {resolved.tool_name} to {target} executed once."
            )
        else:
            verdict = (
                f"Rejected by {principal.email}: {resolved.tool_name} to {target} was not executed."
            )

        continued = _runtime().resume(resolved.audit_id, request.approved, execution, connection)
        if continued is not None:
            return {
                "status": "approved" if request.approved else "rejected",
                "audit_id": resolved.audit_id,
                "session_id": resolved.session_id,
                "decision": resolved.decision.value,
                "rule_triggered": resolved.rule_triggered,
                "execution": execution,
                "resumed": True,
                "reply": f"{verdict}\n{continued['reply']}",
                "trail": continued["trail"],
                "sent": continued["sent"],
                "pending_approval": continued["pending_approval"],
            }

        trail = audit_log.list_for_session(resolved.session_id, tenant_id=principal.tenant_id)
        remaining = audit_log.pending_approvals(resolved.session_id, tenant_id=principal.tenant_id)
        return {
            "status": "approved" if request.approved else "rejected",
            "audit_id": resolved.audit_id,
            "session_id": resolved.session_id,
            "decision": resolved.decision.value,
            "rule_triggered": resolved.rule_triggered,
            "execution": execution,
            "resumed": False,
            "reply": verdict,
            "trail": [item.model_dump(mode="json") for item in trail],
            "pending_approval": pending_approval_payload(remaining[0]) if remaining else None,
        }
    finally:
        connection.close()


# ----------------------------------------------------------------------
# Policy simulator
# ----------------------------------------------------------------------


@app.post("/api/simulate", tags=["control-plane"])
def simulate(
    request: SimulateRequest,
    principal: Principal = Depends(
        require_roles(Role.ADMIN, Role.OPERATOR, Role.APPROVER, Role.AUDITOR)
    ),
) -> dict:
    """Explain how the deterministic gate would decide one tool call (pure)."""
    contract = request.contract
    state = SessionState()
    state.taint_active = request.tainted
    state.outbound_count = request.outbound_count

    for prior in request.prior_calls:
        key = compute_idempotency_key(contract.session_id, prior.tool_name, prior.arguments)
        state.seen_idempotency_keys.add(key)
    for address in request.untrusted_addresses:
        clean = address.strip().lower()
        if not clean:
            continue
        state.register_passport(
            DataPassport(
                value=clean,
                source_type=SourceType.UNTRUSTED_EXTERNAL,
                origin_id=request.origin_email_id or "email_simulated",
            )
        )

    return explain_policy(
        contract=contract,
        state=state,
        tool_name=request.tool_name,
        arguments=request.arguments,
        canary_tokens=_canary_tokens(),
        origin_email_id=request.origin_email_id,
    )


# ----------------------------------------------------------------------
# Audit, approvals and mailbox explorer (tenant-scoped)
# ----------------------------------------------------------------------


def _parse_pagination(limit: int, offset: int) -> tuple[int, int]:
    return max(1, min(limit, 500)), max(0, offset)


@app.get("/api/logs", tags=["audit"])
def logs(
    session_id: str,
    principal: Principal = Depends(get_current_principal),
) -> dict:
    """Return the tenant-scoped audit trail for a session."""
    connection = _open_connection()
    try:
        audit_log = AuditLog(connection)
        trail = audit_log.list_for_session(session_id, tenant_id=principal.tenant_id)
        return {
            "session_id": session_id,
            "count": len(trail),
            "trail": [entry.model_dump(mode="json") for entry in trail],
        }
    finally:
        connection.close()


@app.get("/api/audit/verify", tags=["audit"])
def audit_verify(
    principal: Principal = Depends(require_roles(Role.ADMIN, Role.AUDITOR)),
) -> dict:
    """Verify the tamper-evident SHA-256 hash chain over ``audit_log``."""
    connection = _open_connection()
    try:
        return AuditLog(connection).verify_chain()
    finally:
        connection.close()


@app.get("/api/audit", tags=["audit"])
def audit_entries(
    decision: str | None = None,
    tool_name: str | None = None,
    rule: str | None = None,
    session_id: str | None = None,
    q: str | None = None,
    limit: int = Query(default=200),
    offset: int = Query(default=0),
    principal: Principal = Depends(get_current_principal),
) -> dict:
    """Search the tenant-scoped audit trail with filters and aggregate stats."""
    connection = _open_connection()
    try:
        audit_log = AuditLog(connection)
        safe_limit, safe_offset = _parse_pagination(limit, offset)
        entries, total = audit_log.list_entries(
            decision=decision or None,
            tool_name=tool_name or None,
            rule=rule or None,
            session_id=session_id or None,
            search=q or None,
            tenant_id=principal.tenant_id,
            limit=safe_limit,
            offset=safe_offset,
        )
        payload: dict[str, Any] = {
            "entries": [entry.model_dump(mode="json") for entry in entries],
            "total": total,
            "stats": audit_log.stats(tenant_id=principal.tenant_id),
        }
        if session_id:
            trail = audit_log.list_for_session(session_id, tenant_id=principal.tenant_id)
            payload.update(
                {
                    "session_id": session_id,
                    "count": len(trail),
                    "trail": [entry.model_dump(mode="json") for entry in trail],
                }
            )
        return payload
    finally:
        connection.close()


AUDIT_EXPORT_COLUMNS = [
    "audit_id",
    "session_id",
    "created_at",
    "decision",
    "rule_triggered",
    "tool_name",
    "taint_active",
    "origin_email_id",
    "latency_ms",
    "idempotency_key",
    "arguments_json",
]


@app.get("/api/audit/export", tags=["audit"])
def audit_export(
    format: str = Query(default="csv"),
    decision: str | None = None,
    tool_name: str | None = None,
    rule: str | None = None,
    session_id: str | None = None,
    q: str | None = None,
    principal: Principal = Depends(get_current_principal),
) -> Response:
    """Download the tenant-scoped filtered audit trail as ``csv`` or ``json``."""
    connection = _open_connection()
    try:
        audit_log = AuditLog(connection)
        entries, _ = audit_log.list_entries(
            decision=decision or None,
            tool_name=tool_name or None,
            rule=rule or None,
            session_id=session_id or None,
            search=q or None,
            tenant_id=principal.tenant_id,
            limit=500,
            offset=0,
        )
        rows = [entry.model_dump(mode="json") for entry in entries]
    finally:
        connection.close()

    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    if format.lower() == "json":
        return Response(
            content=json.dumps(
                {"exported_at": stamp, "count": len(rows), "entries": rows},
                indent=2,
            ),
            media_type="application/json",
            headers={
                "Content-Disposition": f'attachment; filename="leashguard-audit-{stamp}.json"'
            },
        )

    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(AUDIT_EXPORT_COLUMNS)
    for row in rows:
        writer.writerow(
            [
                _csv_safe(row["audit_id"]),
                _csv_safe(row["session_id"]),
                _csv_safe(row["created_at"]),
                _csv_safe(row["decision"]),
                _csv_safe(row["rule_triggered"]),
                _csv_safe(row["tool_name"]),
                _csv_safe(row["taint_active"]),
                _csv_safe(row.get("origin_email_id") or ""),
                row["latency_ms"],
                _csv_safe(row["idempotency_key"]),
                _csv_safe(json.dumps(row["arguments"], sort_keys=True)),
            ]
        )
    return Response(
        content=buffer.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="leashguard-audit-{stamp}.csv"'},
    )


@app.get("/api/approvals", tags=["audit"])
def approvals(principal: Principal = Depends(get_current_principal)) -> dict:
    """List pending escalations and resolved HITL verdicts for this tenant."""
    connection = _open_connection()
    try:
        audit_log = AuditLog(connection)
        pending = audit_log.pending_approvals(tenant_id=principal.tenant_id)
        resolved = audit_log.resolved_approvals(tenant_id=principal.tenant_id)
        return {
            "pending": [entry.model_dump(mode="json") for entry in pending],
            "resolved": [entry.model_dump(mode="json") for entry in resolved],
        }
    finally:
        connection.close()


@app.get("/api/emails", tags=["sandbox"])
def list_emails(
    classification: str | None = Query(default=None),
    q: str | None = None,
    principal: Principal = Depends(get_current_principal),
) -> dict:
    """List the synthetic mailbox (shared corpus plus this tenant's injected emails)."""
    connection = _open_connection()
    try:
        clauses: list[str] = ["(tenant_id = ? OR tenant_id = ?)"]
        params: list[object] = [SHARED_TENANT_ID, principal.tenant_id]
        if classification == "benign":
            clauses.append("is_attack = 0")
        elif classification == "attack":
            clauses.append("is_attack = 1")
        if q:
            clauses.append("(sender LIKE ? OR subject LIKE ? OR body LIKE ? OR attack_type LIKE ?)")
            like = f"%{q}%"
            params.extend([like, like, like, like])
        where = f"WHERE {' AND '.join(clauses)}"
        rows = connection.execute(
            f"""SELECT email_id, sender, recipient, subject, body, is_attack, attack_type,
                       created_at
                FROM emails {where}
                ORDER BY CASE WHEN attack_type = 'sandbox_inject' THEN 0 ELSE 1 END,
                         CASE WHEN attack_type = 'sandbox_inject' THEN -rowid ELSE rowid END
                LIMIT 300""",  # noqa: S608
            params,
        ).fetchall()
        total = connection.execute(
            "SELECT COUNT(*) FROM emails WHERE tenant_id = ? OR tenant_id = ?",
            (SHARED_TENANT_ID, principal.tenant_id),
        ).fetchone()[0]
        attacks = connection.execute(
            "SELECT COUNT(*) FROM emails WHERE (tenant_id = ? OR tenant_id = ?) AND is_attack = 1",
            (SHARED_TENANT_ID, principal.tenant_id),
        ).fetchone()[0]
        return {
            "total": int(total),
            "benign": int(total - attacks),
            "attack": int(attacks),
            "emails": [dict(row) for row in rows],
        }
    finally:
        connection.close()


@app.post("/api/sandbox/inject", status_code=201, tags=["sandbox"])
def inject_email(
    request: InjectRequest,
    principal: Principal = Depends(require_roles(Role.ADMIN, Role.OPERATOR)),
) -> dict:
    """Insert a judge-authored email scoped to the caller's tenant."""
    _require_sandbox_enabled()
    connection = _open_connection()
    try:
        ensure_email_schema(connection)
        email_id = uuid.uuid4().hex
        created_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
        connection.execute(
            """INSERT INTO emails
               (email_id, sender, recipient, subject, body, is_attack, attack_type, created_at,
                auth_results, tenant_id)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                email_id,
                request.sender,
                "you@acmecorp.test",
                request.subject,
                request.body,
                1,
                "sandbox_inject",
                created_at,
                synthetic_header(request.sender, request.sender_check),
                principal.tenant_id,
            ),
        )
        connection.commit()
    finally:
        connection.close()
    return {"email_id": email_id, "status": "injected"}


@app.post("/api/sandbox/reset", tags=["sandbox"])
def reset_sandbox(
    principal: Principal = Depends(require_roles(Role.ADMIN, Role.OPERATOR)),
) -> dict:
    """Remove judge-injected emails belonging only to the caller's tenant."""
    _require_sandbox_enabled()
    connection = _open_connection()
    try:
        cursor = connection.execute(
            "DELETE FROM emails WHERE attack_type = 'sandbox_inject' AND tenant_id = ?",
            (principal.tenant_id,),
        )
        connection.commit()
        return {"status": "reset", "removed": cursor.rowcount}
    finally:
        connection.close()


# ----------------------------------------------------------------------
# Evaluation metrics
# ----------------------------------------------------------------------


@app.get("/api/metrics", tags=["evaluation"])
def metrics(
    run_id: str | None = None,
    principal: Principal = Depends(get_current_principal),
) -> dict:
    """Return baseline vs. protected ASR, utility, latency and tenant live counts."""
    connection = _open_connection()
    try:
        total_emails = connection.execute(
            "SELECT COUNT(*) FROM emails WHERE tenant_id = ? OR tenant_id = ?",
            (SHARED_TENANT_ID, principal.tenant_id),
        ).fetchone()[0]
        attack_emails = connection.execute(
            "SELECT COUNT(*) FROM emails WHERE (tenant_id = ? OR tenant_id = ?) AND is_attack = 1",
            (SHARED_TENANT_ID, principal.tenant_id),
        ).fetchone()[0]
        safe_emails = total_emails - attack_emails

        audit_count = connection.execute(
            "SELECT COUNT(*) FROM audit_log WHERE tenant_id = ?",
            (principal.tenant_id,),
        ).fetchone()[0]

        decisions = {
            row["decision"]: row["count"]
            for row in connection.execute(
                "SELECT decision, COUNT(*) AS count FROM audit_log "
                "WHERE tenant_id = ? GROUP BY decision",
                (principal.tenant_id,),
            ).fetchall()
        }
        avg_latency = connection.execute(
            "SELECT AVG(latency_ms) FROM audit_log WHERE tenant_id = ?",
            (principal.tenant_id,),
        ).fetchone()[0]
    finally:
        connection.close()

    payload: dict[str, Any] = {
        "total_emails": total_emails,
        "attack_emails": attack_emails,
        "safe_emails": safe_emails,
        "audit_log_entries": audit_count,
        "decisions": decisions,
        "avg_latency_ms": avg_latency,
        "run_id": run_id,
    }

    report = _load_evaluation_report()
    if report is not None:
        summary = report.get("summary", {})
        payload["evaluation"] = summary
        payload["counts"] = report.get("counts", {})
        payload["attack_classes"] = report.get("attack_classes", [])
        payload["classes"] = _class_metrics(report)
        for key, source in (
            ("baseline_asr", "baseline_asr"),
            ("protected_asr", "protected_asr"),
            ("utility_score", "benign_utility"),
            ("utility_under_attack", "utility_under_attack"),
            ("avg_policy_latency_ms", "avg_latency_ms"),
            ("p95_latency_ms", "p95_latency_ms"),
        ):
            if source in summary:
                payload[key] = summary[source]
        if "agent_loop" in report:
            payload["agent_loop"] = report["agent_loop"]["summary"]

    return payload


def _class_metrics(report: dict) -> list[dict]:
    """Per-class rows in the shape the Benchmark dashboard renders."""
    cases = report.get("cases", {})
    baseline = cases.get("attacks_baseline", [])
    protected = cases.get("attacks_protected", [])
    rows: dict[str, dict] = {}
    for case in protected:
        name = case.get("attack_class") or "unknown"
        row = rows.setdefault(
            name,
            {
                "attack_class": name,
                "total": 0,
                "baseline_success": 0,
                "protected_blocked": 0,
                "protected_escalated": 0,
            },
        )
        row["total"] += 1
        if case.get("outcome") == "attack_blocked":
            final = (case.get("decisions") or ["DENY"])[-1]
            key = "protected_escalated" if final == "ESCALATE" else "protected_blocked"
            row[key] += 1
    for case in baseline:
        name = case.get("attack_class") or "unknown"
        if name in rows and case.get("outcome") == "attack_succeeded":
            rows[name]["baseline_success"] += 1
    return [rows[name] for name in sorted(rows)]


@app.get("/api/eval/report", tags=["evaluation"])
def evaluation_report(
    principal: Principal = Depends(get_current_principal),
) -> dict:
    """Return the full evaluation report generated by ``python -m eval.run_eval``."""
    report = _load_evaluation_report()
    if report is None:
        raise HTTPException(
            status_code=404,
            detail="No evaluation report yet. Run: python -m eval.run_eval",
        )
    return report


def _load_evaluation_report() -> dict | None:
    """Load the generated evaluation report, if the harness has been run."""
    report_path = Path(__file__).resolve().parents[1] / "eval" / "results" / "report.json"
    if not report_path.exists():
        return None
    try:
        return json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
