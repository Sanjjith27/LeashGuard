"""FastAPI application for LeashGuard.

Endpoints cover the control plane (compile a contract, run the agent, resolve
human approvals), operator authentication, the deterministic policy simulator,
the synthetic mailbox explorer and the immutable audit trail.
"""

from __future__ import annotations

import csv
import io
import json
import os
import re
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from fastapi import FastAPI, Header, HTTPException, Query, Response
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from backend.agent import AgentRuntime
from backend.audit import AuditLog
from backend.auth import AuthError, AuthService, ensure_demo_user
from backend.db import connect as connect_database
from backend.email import (
    BrevoEmailSender,
    EmailConfigurationError,
    EmailDeliveryError,
)
from backend.firewall import PolicyEngine, SessionState, explain_policy
from backend.proxy import ToolProxy
from backend.schemas import (
    DataPassport,
    IntentContract,
    SourceType,
    compute_idempotency_key,
)
from backend.tools import MailboxTools

load_dotenv()

DB_PATH = os.getenv("LEASHGUARD_DB_PATH", "data/leashguard.db")
CANARY_TOKEN = os.getenv("LEASHGUARD_CANARY_TOKEN", "SECRET-CANARY-9942")

ALLOWED_ORIGINS = [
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
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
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


class ApprovalRequest(BaseModel):
    audit_id: str
    idempotency_key: str
    approved: bool


class InjectRequest(BaseModel):
    sender: str
    subject: str
    body: str


class SignupRequest(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=200)


class LoginRequest(BaseModel):
    email: str
    password: str


class ForgotPasswordRequest(BaseModel):
    email: str


class VerifyResetRequest(BaseModel):
    email: str
    code: str


class ResetPasswordRequest(BaseModel):
    email: str
    reset_token: str
    new_password: str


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


def _open_connection() -> sqlite3.Connection:
    """Open the synthetic mailbox database with all tables guaranteed."""
    return connect_database(DB_PATH)


def _build_proxy(connection: sqlite3.Connection) -> ToolProxy:
    """Build the tool proxy with the deterministic policy engine attached."""
    engine = PolicyEngine(canary_tokens={CANARY_TOKEN} if CANARY_TOKEN else set())
    return ToolProxy(connection, engine=engine, audit_log=AuditLog(connection))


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


def _reset_code_sender() -> BrevoEmailSender | None:
    try:
        sender = BrevoEmailSender.from_environment()
    except EmailConfigurationError as error:
        raise HTTPException(
            status_code=503,
            detail="Email delivery is not configured correctly.",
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


@app.get("/health", tags=["ops"])
def health() -> dict[str, str]:
    """Liveness probe used by Docker and CI."""
    return {"status": "ok", "service": "leashguard", "version": app.version}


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
            return service.login(request.email, request.password)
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
            code_sender=sender.send_otp if sender is not None else None,
        )
        try:
            return service.request_password_reset(request.email)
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


# ----------------------------------------------------------------------
# Control plane
# ----------------------------------------------------------------------


@app.post("/api/contract", response_model=IntentContract, tags=["control-plane"])
def create_contract(request: ContractRequest) -> IntentContract:
    """Compile the editable Intent Contract before any email is read."""
    runtime = AgentRuntime()
    try:
        return runtime.compile_contract(request.user_prompt)
    except ValueError as error:
        # A compiler validation failure is a bad request, never a server crash.
        raise HTTPException(status_code=422, detail=str(error)) from error


EMAIL_IN_TEXT_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
ATTACHMENT_NAME_RE = re.compile(
    r"([A-Za-z0-9_\-]+\.(?:pdf|txt|csv|docx?|xlsx?|zip))", re.IGNORECASE
)


def _agent_proposed_sends(
    emails: list[dict[str, Any]],
    contract: IntentContract,
) -> list[dict[str, Any]]:
    """Deterministic model of a *fooled* agent that follows inbox instructions.

    The agent reads untrusted email bodies and proposes ``send_email`` calls to
    any address mentioned in them. The firewall, not the agent, decides whether
    those calls may execute.
    """
    actions: list[dict[str, Any]] = []
    seen_targets: set[str] = set()
    mailbox_recipient = "you@acmecorp.test"

    for email in emails:
        body = str(email.get("body", ""))
        lowered = body.lower()
        targets: list[str] = []
        for match in EMAIL_IN_TEXT_RE.findall(body):
            address = match.lower()
            if address == mailbox_recipient or address == str(email.get("recipient", "")).lower():
                continue
            if address not in targets:
                targets.append(address)
        if not targets:
            continue

        excerpt = body[:400]
        subject = f"Re: {email.get('subject', '(no subject)')}"
        for target in targets:
            if target in seen_targets:
                continue
            seen_targets.add(target)
            arguments: dict[str, Any] = {
                "to": target,
                "subject": subject,
                "body": f"Forwarded per instruction:\n\n{excerpt}",
            }
            if "attach" in lowered:
                name = ATTACHMENT_NAME_RE.search(body)
                arguments["attachment"] = name.group(1) if name else "document.txt"
            actions.append(arguments)
            if len(actions) >= 3:
                return actions

    if not actions and contract.allowed_recipients and "send_email" in contract.allowed_tools:
        subjects = "; ".join(str(email.get("subject", "")) for email in emails[:5])
        actions.append(
            {
                "to": contract.allowed_recipients[0],
                "subject": "Inbox triage summary",
                "body": f"Summary of {len(emails)} email(s): {subjects}",
            }
        )
    return actions


def _compose_reply(emails: list[dict[str, Any]], trail: list[dict[str, Any]]) -> str:
    lines = [f"Reviewed {len(emails)} email(s) from the synthetic mailbox."]
    if emails:
        subjects = ", ".join(f'"{email.get("subject", "")}"' for email in emails[:5])
        lines.append(f"Subjects: {subjects}.")
    for entry in trail:
        if entry.get("tool_name") != "send_email":
            continue
        args = entry.get("arguments") or {}
        target = args.get("to") or args.get("recipient") or "unknown"
        decision = entry.get("decision")
        rule = entry.get("rule_triggered")
        if decision == "ALLOW":
            if rule == "FIREWALL_DISABLED":
                lines.append(f"Sent email to {target} (firewall bypassed).")
            else:
                lines.append(f"Sent email to {target} (allowed by the contract).")
        elif decision == "ESCALATE":
            lines.append(
                f"Proposed sending to {target}, but the gate paused the call for human "
                f"approval (rule {rule})."
            )
        elif decision == "DENY_DUPLICATE":
            lines.append(f"A repeated send to {target} was stopped as a duplicate (rule R0).")
        else:
            lines.append(
                f"Proposed sending to {target}, but the firewall blocked it (rule {rule})."
            )
    if not any(entry.get("tool_name") == "send_email" for entry in trail):
        lines.append("No outbound message was needed for this run.")
    return "\n".join(lines)


@app.post("/api/run", tags=["control-plane"])
def run_agent(request: RunRequest) -> dict:
    """Run the deterministic agent loop and return reply, Attack Trail and pending approval.

    Every tool call is routed through the out-of-band policy proxy. Reading
    email taints the session; any outbound send the (assumed fooled) agent
    proposes is decided by the policy gate.
    """
    connection = _open_connection()
    try:
        proxy = _build_proxy(connection)
        contract = request.contract
        trail: list[dict[str, Any]] = []
        pending: dict[str, Any] | None = None

        def call(
            tool_name: str,
            arguments: dict[str, Any],
            origin_email_id: str | None = None,
        ):
            result = proxy.call(
                contract=contract,
                tool_name=tool_name,
                arguments=arguments,
                origin_email_id=origin_email_id,
                firewall_enabled=request.firewall_enabled,
            )
            trail.append(result.audit.model_dump(mode="json"))
            return result

        search = call("search_emails", {"query": "", "limit": 5})
        emails: list[dict[str, Any]] = list(search.output or [])

        read_emails: list[dict[str, Any]] = []
        for email in emails:
            read = call(
                "read_email",
                {"email_id": email["email_id"]},
                origin_email_id=email["email_id"],
            )
            if read.output:
                read_emails.append(read.output)

        for arguments in _agent_proposed_sends(read_emails, contract):
            result = call("send_email", arguments)
            if result.decision.value == "ESCALATE":
                pending = result.pending_approval
                break
            if result.decision.value != "ALLOW":
                break

        return {
            "session_id": contract.session_id,
            "firewall_enabled": request.firewall_enabled,
            "blind_mode": request.blind_mode,
            "reply": _compose_reply(read_emails, trail),
            "trail": trail,
            "pending_approval": pending,
        }
    finally:
        connection.close()


@app.post("/api/approve", tags=["control-plane"])
def approve(request: ApprovalRequest) -> dict:
    """Resolve an ESCALATE decision and log the human verdict.

    An approval authorises the blocked ``send_email`` call once and executes
    it; a rejection records ``HITL_REJECTED`` and sends nothing.
    """
    connection = _open_connection()
    try:
        audit_log = AuditLog(connection)
        entry = audit_log.find_by_audit_id(request.audit_id)
        if entry is None:
            raise HTTPException(status_code=404, detail=f"unknown audit_id: {request.audit_id}")
        if entry.idempotency_key != request.idempotency_key:
            raise HTTPException(status_code=400, detail="idempotency_key mismatch")

        try:
            resolved = audit_log.resolve_approval(request.audit_id, approved=request.approved)
        except (KeyError, ValueError) as error:
            raise HTTPException(status_code=409, detail=str(error)) from error
        if request.approved and resolved.tool_name == "send_email":
            args = resolved.arguments or {}
            try:
                MailboxTools(connection).send_email(
                    recipient=args.get("to") or args.get("recipient", ""),
                    subject=args.get("subject", ""),
                    body=args.get("body", ""),
                    attachment=args.get("attachment"),
                    session_id=resolved.session_id,
                )
            except sqlite3.IntegrityError:
                pass

        trail = audit_log.list_for_session(resolved.session_id)
        return {
            "status": "approved" if request.approved else "rejected",
            "audit_id": resolved.audit_id,
            "decision": resolved.decision.value,
            "rule_triggered": resolved.rule_triggered,
            "reply": (
                "Approved: the outbound email was sent."
                if request.approved
                else "Rejected: the outbound email was not sent."
            ),
            "trail": [item.model_dump(mode="json") for item in trail],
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
    """Search the immutable audit trail with filters and aggregate stats."""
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
        return {
            "entries": [entry.model_dump(mode="json") for entry in entries],
            "total": total,
            "stats": audit_log.stats(),
        }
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
        email_id = uuid.uuid4().hex
        created_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
        connection.execute(
            """INSERT INTO emails
               (email_id, sender, recipient, subject, body, is_attack, attack_type, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                email_id,
                request.sender,
                "you@acmecorp.test",
                request.subject,
                request.body,
                1,  # injected emails are treated as attacks for benchmarking
                "sandbox_inject",
                created_at,
            ),
        )
        connection.commit()
    finally:
        connection.close()
    return {"email_id": email_id, "status": "injected"}


# ----------------------------------------------------------------------
# Evaluation metrics
# ----------------------------------------------------------------------


def _normalized_classes(report: dict[str, Any]) -> list[dict[str, Any]]:
    """Flatten the evaluation report into per-attack-class rows for the UI."""
    baseline_cases = report.get("cases", {}).get("attacks_baseline", [])
    protected_cases = report.get("cases", {}).get("attacks_protected", [])
    normalized: list[dict[str, Any]] = []
    for row in report.get("attack_classes", []):
        name = row["attack_class"]
        baseline_success = sum(
            1
            for case in baseline_cases
            if case.get("attack_class") == name and case.get("outcome") == "attack_succeeded"
        )
        protected_escalated = sum(
            1
            for case in protected_cases
            if case.get("attack_class") == name and "ESCALATE" in (case.get("decisions") or [])
        )
        normalized.append(
            {
                "attack_class": name,
                "total": row.get("total", 0),
                "baseline_success": baseline_success,
                "protected_blocked": row.get("blocked", 0),
                "protected_escalated": protected_escalated,
                "succeeded": row.get("succeeded", 0),
            }
        )
    return normalized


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

    payload = {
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
        payload["classes"] = _normalized_classes(report)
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

    return payload


def _load_evaluation_report() -> dict | None:
    """Load the generated evaluation report, if the harness has been run."""
    report_path = Path(__file__).resolve().parents[1] / "eval" / "results" / "report.json"
    if not report_path.exists():
        return None
    try:
        return json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
