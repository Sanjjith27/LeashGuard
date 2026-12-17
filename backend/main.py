"""FastAPI application for LeashGuard.

Endpoints mirror the control plane: compile a contract, run the agent, resolve
human approvals, inject sandbox attacks and read benchmark metrics.

Endpoints marked 501 are contract stubs awaiting their owning workstream; the
request/response shapes are stable (see backend/schemas.py).
"""

from __future__ import annotations

import json
import os
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from backend.agent import AgentRuntime
from backend.audit import AuditLog
from backend.firewall import PolicyEngine
from backend.proxy import ToolProxy
from backend.schemas import IntentContract

DB_PATH = os.getenv("LEASHGUARD_DB_PATH", "data/leashguard.db")
CANARY_TOKEN = os.getenv("LEASHGUARD_CANARY_TOKEN", "SECRET-CANARY-9942")


app = FastAPI(
    title="LeashGuard",
    description="Deterministic agent firewall — capability-based execution control.",
    version="0.1.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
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


class ApprovalRequest(BaseModel):
    audit_id: str
    idempotency_key: str
    approved: bool


class InjectRequest(BaseModel):
    sender: str
    subject: str
    body: str


def _not_implemented(owner: str) -> HTTPException:
    return HTTPException(status_code=501, detail=f"Not implemented yet — owned by {owner}")


def _open_connection() -> sqlite3.Connection:
    """Open the synthetic mailbox database."""
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def _build_proxy(connection: sqlite3.Connection) -> ToolProxy:
    """Build the tool proxy with the deterministic policy engine attached."""
    engine = PolicyEngine(canary_tokens={CANARY_TOKEN} if CANARY_TOKEN else set())
    return ToolProxy(connection, engine=engine, audit_log=AuditLog(connection))


@app.get("/health", tags=["ops"])
def health() -> dict[str, str]:
    """Liveness probe used by Docker and CI."""
    return {"status": "ok", "service": "leashguard", "version": app.version}


@app.post("/api/contract", response_model=IntentContract, tags=["control-plane"])
def create_contract(request: ContractRequest) -> IntentContract:
    """Compile the editable Intent Contract before any email is read."""
    runtime = AgentRuntime()
    return runtime.compile_contract(request.user_prompt)


@app.post("/api/run", tags=["control-plane"])
def run_agent(request: RunRequest) -> dict:
    """Run the agent loop; return the reply, Attack Trail or pending approval.

    Every tool call is routed through the out-of-band policy proxy. The response
    carries the Attack Trail (one entry per intercepted call) and, when the gate
    escalates, the pending approval for the human reviewer.
    """
    connection = _open_connection()
    try:
        proxy = _build_proxy(connection)
        result = proxy.call(
            contract=request.contract,
            tool_name="search_emails",
            arguments={"query": "", "limit": 5},
            firewall_enabled=request.firewall_enabled,
        )

        trail = [result.audit.model_dump(mode="json")]
        for email in result.output or []:
            read = proxy.call(
                contract=request.contract,
                tool_name="read_email",
                arguments={"email_id": email["email_id"]},
                origin_email_id=email["email_id"],
                firewall_enabled=request.firewall_enabled,
            )
            trail.append(read.audit.model_dump(mode="json"))

        pending = proxy.audit_log.pending_approvals(request.contract.session_id)
        return {
            "session_id": request.contract.session_id,
            "firewall_enabled": request.firewall_enabled,
            "blind_mode": request.blind_mode,
            "trail": trail,
            "pending_approval": pending[0].model_dump(mode="json") if pending else None,
        }
    finally:
        connection.close()


@app.post("/api/approve", tags=["control-plane"])
def approve(request: ApprovalRequest) -> dict:
    """Resolve an ESCALATE decision and log the human verdict.

    An approval authorises the blocked call once; the decision is written back
    to the audit log with the rule ``HITL_APPROVED`` or ``HITL_REJECTED``.
    """
    connection = _open_connection()
    try:
        audit_log = AuditLog(connection)
        entry = audit_log.find_by_audit_id(request.audit_id)
        if entry is None:
            raise HTTPException(status_code=404, detail=f"unknown audit_id: {request.audit_id}")
        if entry.idempotency_key != request.idempotency_key:
            raise HTTPException(status_code=400, detail="idempotency_key mismatch")

        resolved = audit_log.resolve_approval(request.audit_id, approved=request.approved)
        return {
            "status": "approved" if request.approved else "rejected",
            "audit_id": resolved.audit_id,
            "decision": resolved.decision.value,
            "rule_triggered": resolved.rule_triggered,
        }
    finally:
        connection.close()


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


@app.post("/api/sandbox/inject", status_code=201, tags=["sandbox"])
def inject_email(request: InjectRequest) -> dict:
    """Insert a judge-authored email into the synthetic mailbox."""
    connection = _open_connection()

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
    connection.close()
    return {"email_id": email_id, "status": "injected"}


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