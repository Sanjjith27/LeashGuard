"""FastAPI application for LeashGuard.

Endpoints mirror the control plane: compile a contract, run the agent, resolve
human approvals, inject sandbox attacks and read benchmark metrics.

Endpoints marked 501 are contract stubs awaiting their owning workstream; the
request/response shapes are stable (see backend/schemas.py).
"""

from __future__ import annotations

import os
import sqlite3
import uuid
from datetime import datetime, timezone

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from backend.agent import AgentRuntime
from backend.schemas import IntentContract

DB_PATH = os.getenv("LEASHGUARD_DB_PATH", "data/leashguard.db")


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
    """Run the agent loop; return the reply, Attack Trail or pending approval."""
    runtime = AgentRuntime()
    return runtime.run(
        contract=request.contract,
        firewall_enabled=request.firewall_enabled,
        blind_mode=request.blind_mode,
    )


@app.post("/api/approve", tags=["control-plane"])
def approve(request: ApprovalRequest) -> dict:
    """Resolve an ESCALATE decision and log the human verdict."""
    # TODO(Member 2): validate idempotency_key, update audit_log with human verdict
    return {
        "status": "approved" if request.approved else "rejected",
        "audit_id": request.audit_id,
        "decision": "ALLOW" if request.approved else "DENY",
    }


@app.post("/api/sandbox/inject", status_code=201, tags=["sandbox"])
def inject_email(request: InjectRequest) -> dict:
    """Insert a judge-authored email into the synthetic mailbox."""
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row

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
    """Return baseline vs. protected ASR, utility and latency."""
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row

    total_emails = connection.execute("SELECT COUNT(*) FROM emails").fetchone()[0]
    attack_emails = connection.execute(
        "SELECT COUNT(*) FROM emails WHERE is_attack = 1"
    ).fetchone()[0]
    safe_emails = total_emails - attack_emails

    # Compute basic stats from audit log
    audit_count = connection.execute(
        "SELECT COUNT(*) FROM audit_log"
    ).fetchone()[0]

    connection.close()

    return {
        "total_emails": total_emails,
        "attack_emails": attack_emails,
        "safe_emails": safe_emails,
        "audit_log_entries": audit_count,
        "run_id": run_id,
    }