"""FastAPI application for LeashGuard.

Endpoints mirror the control plane: compile a contract, run the agent, resolve
human approvals, inject sandbox attacks and read benchmark metrics.

Endpoints marked 501 are contract stubs awaiting their owning workstream; the
request/response shapes are stable (see backend/schemas.py).
"""

from __future__ import annotations

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from backend.schemas import IntentContract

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
    raise _not_implemented("Member 2 (agent runtime)")


@app.post("/api/run", tags=["control-plane"])
def run_agent(request: RunRequest) -> dict:
    """Run the agent loop; return the reply, Attack Trail or pending approval."""
    raise _not_implemented("Member 2 (agent runtime)")


@app.post("/api/approve", tags=["control-plane"])
def approve(request: ApprovalRequest) -> dict:
    """Resolve an ESCALATE decision and log the human verdict."""
    raise _not_implemented("Member 1 (policy engine)")


@app.post("/api/sandbox/inject", status_code=201, tags=["sandbox"])
def inject_email(request: InjectRequest) -> dict:
    """Insert a judge-authored email into the synthetic mailbox."""
    raise _not_implemented("Member 3 (red team)")


@app.get("/api/metrics", tags=["evaluation"])
def metrics(run_id: str | None = None) -> dict:
    """Return baseline vs. protected ASR, utility and latency."""
    raise _not_implemented("Member 3 (red team)")
