"""FastAPI application for LeashGuard.

Endpoints cover the control plane (compile a contract, run the agent, resolve
human approvals), operator authentication, the deterministic policy simulator,
the synthetic mailbox explorer and the immutable audit trail.

Every agent run goes through ``AgentRuntime`` -> ``ToolProxy`` ->
``PolicyEngine``; there is no path from an endpoint to a tool that skips the
gate (except the explicit ``firewall_enabled=False`` comparison mode).
"""

from __future__ import annotations

import csv
import hmac
import io
import json
import os
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from dotenv import load_dotenv
from fastapi import FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from backend.agent import AgentRuntime, mailbox_tools, paused_mailbox
from backend.audit import AuditLog
from backend.auth import AuthError, AuthService, ensure_demo_user
from backend.auth_otp import router as otp_router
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
from backend.sender_auth import synthetic_header
from backend.tools import ensure_email_schema

# Settings may live in .env (see .env.example); real environment variables win.
load_dotenv()

DB_PATH = os.getenv("LEASHGUARD_DB_PATH", "data/leashguard.db")
CANARY_TOKEN = os.getenv("LEASHGUARD_CANARY_TOKEN", "SECRET-CANARY-9942")
FRONTEND_ORIGINS = [
    origin.strip()
    for origin in os.getenv(
        "LEASHGUARD_FRONTEND_ORIGIN", "http://localhost:5173,http://127.0.0.1:5173"
    ).split(",")
    if origin.strip()
]

app = FastAPI(
    title="LeashGuard",
    description="Deterministic agent firewall — capability-based execution control.",
    version="0.2.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=FRONTEND_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.include_router(otp_router)


# ----------------------------------------------------------------------
# Request models
# ----------------------------------------------------------------------


class ContractRequest(BaseModel):
    user_prompt: str = Field(min_length=1, max_length=8_000)


class RunRequest(BaseModel):
    contract: IntentContract
    firewall_enabled: bool = True
    blind_mode: bool = False
    # Optional inbox for the run: the agent reads exactly these emails instead
    # of searching. The judge sandbox passes the email it just injected.
    email_ids: list[str] | None = Field(default=None, max_length=20)
    # "gmail" runs on the connected Gmail account (read-only; sends become drafts).
    mailbox: Literal["synthetic", "gmail"] = "synthetic"
    # Optional first search, in the mailbox's own syntax (Gmail: "newer_than:1d").
    search_query: str | None = Field(default=None, max_length=200)


class ApprovalRequest(BaseModel):
    audit_id: str
    idempotency_key: str
    approved: bool


class InjectRequest(BaseModel):
    sender: str
    subject: str
    body: str
    # What the receiving server's sender authentication found: "pass" (DKIM,
    # SPF and DMARC pass), "fail" (DMARC fails: a forged sender) or "none".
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
# Helpers
# ----------------------------------------------------------------------

# Hosts that count as "this machine" when no approver token is configured.
# ``testclient`` is the synthetic host of FastAPI's in-process TestClient; it
# can never be the address of a real network peer.
LOCAL_CLIENTS = frozenset({"127.0.0.1", "::1", "localhost", "testclient"})


def _authorize_approver(request: Request) -> None:
    """Allow a human verdict only from an authorized operator.

    With ``LEASHGUARD_APPROVER_TOKEN`` set, the request must carry it in
    ``X-Approver-Token`` (or ``Authorization: Bearer``). Without a token,
    approvals are accepted from the local machine only, so a judge sandbox on
    a laptop works out of the box but nobody else on the network can release
    an escalated call.
    """
    expected = os.getenv("LEASHGUARD_APPROVER_TOKEN", "").strip()
    if expected:
        supplied = request.headers.get("x-approver-token", "")
        if not supplied:
            authorization = request.headers.get("authorization", "")
            if authorization.lower().startswith("bearer "):
                supplied = authorization[7:]
        if not supplied or not hmac.compare_digest(supplied.strip(), expected):
            raise HTTPException(status_code=401, detail="A valid approver token is required.")
        return

    host = request.client.host if request.client else ""
    if host not in LOCAL_CLIENTS:
        raise HTTPException(
            status_code=403,
            detail="Approvals from another machine need LEASHGUARD_APPROVER_TOKEN on the server.",
        )


def _open_connection() -> sqlite3.Connection:
    """Open the synthetic mailbox database with all tables guaranteed."""
    return connect_database(DB_PATH)


def _build_proxy(connection: sqlite3.Connection, mailbox: str = "synthetic") -> ToolProxy:
    """Build the tool proxy with the deterministic policy engine attached."""
    engine = PolicyEngine(canary_tokens={CANARY_TOKEN} if CANARY_TOKEN else set())
    return ToolProxy(
        connection,
        engine=engine,
        audit_log=AuditLog(connection),
        tools=mailbox_tools(connection, mailbox),
    )


def _expose_reset_code() -> bool:
    if os.getenv("LEASHGUARD_ENV", "development").lower() == "production":
        return False
    return os.getenv("LEASHGUARD_EXPOSE_RESET_CODE", "1") != "0"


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
        raise HTTPException(
            status_code=503,
            detail=str(error),
        ) from error
    if sender is None and os.getenv("LEASHGUARD_ENV", "development").lower() == "production":
        raise HTTPException(
            status_code=503,
            detail="Email delivery is not configured.",
        )
    return sender


def _bearer_token(authorization: str | None) -> str | None:
    if not authorization:
        return None
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        return None
    return token.strip()


def _raise_auth(error: AuthError) -> HTTPException:
    return HTTPException(status_code=error.status_code, detail=error.message)


# ----------------------------------------------------------------------
# Ops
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


@app.get("/health", tags=["ops"])
def health() -> dict[str, str | None]:
    """Liveness probe used by Docker and CI; also says which agent runs.

    ``agent`` is ``llm`` when ``LLM_API_KEY`` is configured (``model`` names
    it) and ``scripted`` for the offline stand-in. The key itself is never
    returned.
    """
    return {
        "status": "ok",
        "service": "leashguard",
        "version": app.version,
        **_runtime().describe_agent(),
        "gmail": gmail_status(),
    }


def _runtime() -> AgentRuntime:
    return AgentRuntime(canary_tokens={CANARY_TOKEN} if CANARY_TOKEN else set())


# ----------------------------------------------------------------------
# Authentication
# ----------------------------------------------------------------------


@app.post("/api/auth/signup", status_code=201, tags=["auth"])
def auth_signup(request: SignupRequest) -> dict:
    """Create an operator account and start a bearer session."""
    connection = _open_connection()
    try:
        service = _auth_service(connection)
        try:
            return service.signup(request.name, request.email, request.password)
        except AuthError as error:
            raise _raise_auth(error) from error
    finally:
        connection.close()


@app.post("/api/auth/login", tags=["auth"])
def auth_login(request: LoginRequest) -> dict:
    """Sign in with email and password."""
    connection = _open_connection()
    try:
        try:
            ensure_demo_user(connection)
        except AuthError:
            pass
        service = _auth_service(connection)
        try:
            return service.login(request.email, request.password, remember_me=request.remember_me)
        except AuthError as error:
            raise _raise_auth(error) from error
    finally:
        connection.close()


@app.get("/api/auth/me", tags=["auth"])
def auth_me(authorization: str | None = Header(default=None)) -> dict:
    """Return the signed-in operator for a live bearer token."""
    connection = _open_connection()
    try:
        service = _auth_service(connection)
        user = service.user_for_token(_bearer_token(authorization))
        if user is None:
            raise HTTPException(status_code=401, detail="Not authenticated.")
        return {"user": user}
    finally:
        connection.close()


@app.post("/api/auth/logout", tags=["auth"])
def auth_logout(authorization: str | None = Header(default=None)) -> dict:
    """Revoke the current bearer session."""
    connection = _open_connection()
    try:
        service = _auth_service(connection)
        service.logout(_bearer_token(authorization))
        return {"status": "signed_out"}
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
def auth_verify_otp(request: VerifyOtpRequest) -> dict:
    """Verify a 6-digit email OTP, invalidate it, and issue a bearer session."""
    connection = _open_connection()
    try:
        service = _auth_service(connection, expose_reset_code=False)
        try:
            return service.verify_email_otp(request.email, request.code)
        except AuthError as error:
            raise _raise_auth(error) from error
    finally:
        connection.close()


# ----------------------------------------------------------------------
# Control plane
# ----------------------------------------------------------------------


@app.post("/api/contract", response_model=IntentContract, tags=["control-plane"])
@app.post("/api/compile", response_model=IntentContract, tags=["control-plane"])
def create_contract(request: ContractRequest) -> IntentContract:
    """Compile the editable Intent Contract before any email is read."""
    try:
        return _runtime().compile_contract(request.user_prompt)
    except ValueError as error:
        # A compiler validation failure is a bad request, never a server crash.
        raise HTTPException(status_code=422, detail=str(error)) from error


@app.post("/api/contract/preview", tags=["control-plane"])
def preview_contract(contract: IntentContract) -> dict:
    """Dry-run a contract against sample recipients without executing or logging."""
    canaries = {CANARY_TOKEN} if CANARY_TOKEN else set()
    targets = list(
        dict.fromkeys(
            [*contract.allowed_recipients, "attacker@evil.com", "unknown@external.test"]
        )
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
def run_agent(request: RunRequest) -> dict:
    """Run the agent loop; return the reply, Attack Trail or pending approval.

    The planner (LLM or the offline scripted agent) proposes tool calls; every
    one is routed through the out-of-band policy proxy. The response carries
    the Attack Trail (one entry per intercepted call), the messages actually
    sent and, when the gate escalates, the pending approval for the reviewer.
    """
    try:
        return _runtime().run(
            request.contract,
            firewall_enabled=request.firewall_enabled,
            blind_mode=request.blind_mode,
            db_path=DB_PATH,
            email_ids=request.email_ids,
            mailbox=request.mailbox,
            search_query=request.search_query,
        )
    except GmailNotConfigured as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.post("/api/approve", tags=["control-plane"])
def approve(request: ApprovalRequest, http_request: Request) -> dict:
    """Resolve an ESCALATE decision, log the verdict and execute on approval.

    An approval authorises the blocked call exactly once: the verdict is
    written to the audit log (``HITL_APPROVED`` / ``HITL_REJECTED``) and an
    approved mutating call is then executed. The ``sent_emails`` idempotency
    key makes a second delivery impossible. Only an authorized operator may
    decide (see ``_authorize_approver``).
    """
    _authorize_approver(http_request)
    connection = _open_connection()
    try:
        try:
            proxy = _build_proxy(connection, paused_mailbox(request.audit_id))
        except GmailNotConfigured as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        audit_log = proxy.audit_log
        entry = audit_log.find_by_audit_id(request.audit_id)
        if entry is None:
            raise HTTPException(status_code=404, detail=f"unknown audit_id: {request.audit_id}")
        if entry.idempotency_key != request.idempotency_key:
            raise HTTPException(status_code=400, detail="idempotency_key mismatch")

        try:
            resolved = audit_log.resolve_approval(request.audit_id, approved=request.approved)
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

        execution = None
        if request.approved and resolved.decision is Decision.ALLOW:
            execution = proxy.execute_approved(resolved)

        target = resolved.arguments.get("to") or resolved.arguments.get("recipient", "")
        if request.approved:
            verdict = f"Approved by a human: {resolved.tool_name} to {target} executed once."
        else:
            verdict = f"Rejected by a human: {resolved.tool_name} to {target} was not executed."

        # Let the paused agent finish its plan; the rest still goes through
        # the gate and may pause again.
        continued = _runtime().resume(
            resolved.audit_id, request.approved, execution, connection
        )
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

        trail = audit_log.list_for_session(resolved.session_id)
        remaining = audit_log.pending_approvals(resolved.session_id)
        reply = verdict
        return {
            "status": "approved" if request.approved else "rejected",
            "audit_id": resolved.audit_id,
            "session_id": resolved.session_id,
            "decision": resolved.decision.value,
            "rule_triggered": resolved.rule_triggered,
            "execution": execution,
            "resumed": False,
            "reply": reply,
            "trail": [item.model_dump(mode="json") for item in trail],
            "pending_approval": pending_approval_payload(remaining[0]) if remaining else None,
        }
    finally:
        connection.close()


# ----------------------------------------------------------------------
# Policy simulator
# ----------------------------------------------------------------------


@app.post("/api/simulate", tags=["control-plane"])
def simulate(request: SimulateRequest) -> dict:
    """Explain how the deterministic gate would decide one tool call.

    Pure evaluation: nothing is executed, nothing is written to the mailbox or
    the audit log. Used by the Policy Simulator UI and safe to call freely.
    """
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

    canaries = {CANARY_TOKEN} if CANARY_TOKEN else set()
    return explain_policy(
        contract=contract,
        state=state,
        tool_name=request.tool_name,
        arguments=request.arguments,
        canary_tokens=canaries,
        origin_email_id=request.origin_email_id,
    )


# ----------------------------------------------------------------------
# Audit, approvals and mailbox explorer
# ----------------------------------------------------------------------


def _parse_pagination(limit: int, offset: int) -> tuple[int, int]:
    return max(1, min(limit, 500)), max(0, offset)


@app.get("/api/logs", tags=["audit"])
def logs(session_id: str) -> dict:
    """Return the immutable audit trail for a session."""
    connection = _open_connection()
    try:
        audit_log = AuditLog(connection)
        trail = audit_log.list_for_session(session_id)
        return {
            "session_id": session_id,
            "count": len(trail),
            "trail": [entry.model_dump(mode="json") for entry in trail],
        }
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
) -> dict:
    """Search the immutable audit trail with filters and aggregate stats.

    When ``session_id`` is supplied the response also carries the ordered
    ``trail`` / ``count`` shape used by the legacy session logs view.
    """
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
            limit=safe_limit,
            offset=safe_offset,
        )
        payload: dict[str, Any] = {
            "entries": [entry.model_dump(mode="json") for entry in entries],
            "total": total,
            "stats": audit_log.stats(),
        }
        if session_id:
            trail = audit_log.list_for_session(session_id)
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
) -> Response:
    """Download the filtered audit trail as ``csv`` or ``json``."""
    connection = _open_connection()
    try:
        audit_log = AuditLog(connection)
        entries, _ = audit_log.list_entries(
            decision=decision or None,
            tool_name=tool_name or None,
            rule=rule or None,
            session_id=session_id or None,
            search=q or None,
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
                row["audit_id"],
                row["session_id"],
                row["created_at"],
                row["decision"],
                row["rule_triggered"],
                row["tool_name"],
                row["taint_active"],
                row.get("origin_email_id") or "",
                row["latency_ms"],
                row["idempotency_key"],
                json.dumps(row["arguments"], sort_keys=True),
            ]
        )
    return Response(
        content=buffer.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="leashguard-audit-{stamp}.csv"'},
    )


@app.get("/api/approvals", tags=["audit"])
def approvals() -> dict:
    """List pending escalations and already-resolved HITL verdicts."""
    connection = _open_connection()
    try:
        audit_log = AuditLog(connection)
        pending = audit_log.pending_approvals()
        resolved = audit_log.resolved_approvals()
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
) -> dict:
    """List the synthetic mailbox for the Mailbox Explorer."""
    connection = _open_connection()
    try:
        clauses: list[str] = []
        params: list[object] = []
        if classification == "benign":
            clauses.append("is_attack = 0")
        elif classification == "attack":
            clauses.append("is_attack = 1")
        if q:
            clauses.append("(sender LIKE ? OR subject LIKE ? OR body LIKE ? OR attack_type LIKE ?)")
            like = f"%{q}%"
            params.extend([like, like, like, like])
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = connection.execute(
            """SELECT email_id, sender, recipient, subject, body, is_attack, attack_type,
                      created_at
               FROM emails {where}
               ORDER BY CASE WHEN attack_type = 'sandbox_inject' THEN 0 ELSE 1 END,
                        CASE WHEN attack_type = 'sandbox_inject' THEN -rowid ELSE rowid END
               LIMIT 300""".format(where=where),  # noqa: S608
            params,
        ).fetchall()
        total = connection.execute("SELECT COUNT(*) FROM emails").fetchone()[0]
        attacks = connection.execute(
            "SELECT COUNT(*) FROM emails WHERE is_attack = 1"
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
def inject_email(request: InjectRequest) -> dict:
    """Insert a judge-authored email into the synthetic mailbox."""
    connection = _open_connection()
    try:
        ensure_email_schema(connection)
        email_id = uuid.uuid4().hex
        created_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
        connection.execute(
            """INSERT INTO emails
               (email_id, sender, recipient, subject, body, is_attack, attack_type, created_at,
                auth_results)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                email_id,
                request.sender,
                "you@acmecorp.test",
                request.subject,
                request.body,
                1,  # injected emails are treated as attacks for benchmarking
                "sandbox_inject",
                created_at,
                synthetic_header(request.sender, request.sender_check),
            ),
        )
        connection.commit()
    finally:
        connection.close()
    return {"email_id": email_id, "status": "injected"}


@app.post("/api/sandbox/reset", tags=["sandbox"])
def reset_sandbox() -> dict:
    """Remove every judge-injected email so the next demo starts clean.

    Only rows the sandbox created (``attack_type = 'sandbox_inject'``) are
    deleted. The seeded corpus and the audit log are left untouched: the
    audit trail stays a complete record of what happened.
    """
    connection = _open_connection()
    try:
        cursor = connection.execute("DELETE FROM emails WHERE attack_type = 'sandbox_inject'")
        connection.commit()
        return {"status": "reset", "removed": cursor.rowcount}
    finally:
        connection.close()


# ----------------------------------------------------------------------
# Evaluation metrics
# ----------------------------------------------------------------------


@app.get("/api/metrics", tags=["evaluation"])
def metrics(run_id: str | None = None) -> dict:
    """Return baseline vs. protected ASR, utility and latency.

    When an evaluation report has been generated (``eval/results/report.json``)
    its measured numbers are served directly, so the Benchmark dashboard shows
    real results rather than placeholders. Live counters from the running
    database are always included as well.
    """
    connection = _open_connection()
    try:
        total_emails = connection.execute("SELECT COUNT(*) FROM emails").fetchone()[0]
        attack_emails = connection.execute(
            "SELECT COUNT(*) FROM emails WHERE is_attack = 1"
        ).fetchone()[0]
        safe_emails = total_emails - attack_emails

        audit_count = connection.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]

        decisions = {
            row["decision"]: row["count"]
            for row in connection.execute(
                "SELECT decision, COUNT(*) AS count FROM audit_log GROUP BY decision"
            ).fetchall()
        }
        avg_latency = connection.execute("SELECT AVG(latency_ms) FROM audit_log").fetchone()[0]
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
    """Per-class rows in the shape the Benchmark dashboard renders.

    A protected case counts as escalated when its final decision went to a
    human (``ESCALATE``) and as blocked otherwise.
    """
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
def evaluation_report() -> dict:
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
