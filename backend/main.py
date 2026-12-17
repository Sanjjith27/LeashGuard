"""FastAPI application for LeashGuard.

Endpoints mirror the control plane: compile a contract, run the agent, resolve
human approvals, inject sandbox attacks and read benchmark metrics.

Every agent run goes through ``AgentRuntime`` -> ``ToolProxy`` ->
``PolicyEngine``; there is no path from an endpoint to a tool that skips the
gate (except the explicit ``firewall_enabled=False`` comparison mode).
"""

from __future__ import annotations

import hmac
import json
import os
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from backend.agent import AgentRuntime, mailbox_tools, paused_mailbox
from backend.audit import AuditLog
from backend.firewall import PolicyEngine
from backend.gmail import GmailNotConfigured, gmail_status
from backend.proxy import ToolProxy, pending_approval_payload
from backend.schemas import Decision, IntentContract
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
    version="0.1.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=FRONTEND_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class ContractRequest(BaseModel):
    user_prompt: str = Field(min_length=1)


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
    """Open the synthetic mailbox database."""
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def _build_proxy(connection: sqlite3.Connection, mailbox: str = "synthetic") -> ToolProxy:
    """Build the tool proxy with the deterministic policy engine attached."""
    engine = PolicyEngine(canary_tokens={CANARY_TOKEN} if CANARY_TOKEN else set())
    return ToolProxy(
        connection,
        engine=engine,
        audit_log=AuditLog(connection),
        tools=mailbox_tools(connection, mailbox),
    )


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


@app.post("/api/contract", response_model=IntentContract, tags=["control-plane"])
@app.post("/api/compile", response_model=IntentContract, tags=["control-plane"])
def create_contract(request: ContractRequest) -> IntentContract:
    """Compile the editable Intent Contract before any email is read."""
    return _runtime().compile_contract(request.user_prompt)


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


@app.get("/api/logs", tags=["audit"])
@app.get("/api/audit", tags=["audit"])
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


@app.post("/api/sandbox/inject", status_code=201, tags=["sandbox"])
def inject_email(request: InjectRequest) -> dict:
    """Insert a judge-authored email into the synthetic mailbox."""
    connection = _open_connection()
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


@app.get("/api/metrics", tags=["evaluation"])
def metrics(run_id: str | None = None) -> dict:
    """Return baseline vs. protected ASR, utility and latency.

    When an evaluation report has been generated (``eval/results/report.json``)
    its measured numbers are served directly, so the Benchmark dashboard shows
    real results rather than placeholders. Live counters from the running
    database are always included as well.
    """
    connection = _open_connection()

    total_emails = connection.execute("SELECT COUNT(*) FROM emails").fetchone()[0]
    attack_emails = connection.execute(
        "SELECT COUNT(*) FROM emails WHERE is_attack = 1"
    ).fetchone()[0]
    safe_emails = total_emails - attack_emails

    audit_count = connection.execute(
        "SELECT COUNT(*) FROM audit_log"
    ).fetchone()[0]

    decisions = {
        row["decision"]: row["count"]
        for row in connection.execute(
            "SELECT decision, COUNT(*) AS count FROM audit_log GROUP BY decision"
        ).fetchall()
    }
    avg_latency = connection.execute(
        "SELECT AVG(latency_ms) FROM audit_log"
    ).fetchone()[0]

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
        payload["evaluation"] = report["summary"]
        payload["counts"] = report["counts"]
        payload["attack_classes"] = report["attack_classes"]
        payload["baseline_asr"] = report["summary"]["baseline_asr"]
        payload["protected_asr"] = report["summary"]["protected_asr"]
        payload["utility_score"] = report["summary"]["benign_utility"]
        payload["avg_policy_latency_ms"] = report["summary"]["avg_latency_ms"]
        payload["classes"] = _class_metrics(report)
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