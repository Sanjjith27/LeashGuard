# LeashGuard Architecture

Core principle: **AI agents can propose actions, but only LeashGuard can authorize and execute them.**

```text
USER / APPLICATION
        │
        ▼
Authentication (Bearer / HttpOnly cookie) + SecurityMiddleware (headers, body cap, rate limit)
        │
        ▼
FastAPI Control Plane (RBAC + tenant_id derived from authenticated Principal)
        │
        ▼
AI Agent Runtime (Untrusted Planner: LLMPlanner / ScriptedPlanner, temp=0)
        │  Proposed Tool Call
        ▼
ToolGateway / ToolProxy (Single Authorization Boundary)
  1. Principal & Tenant check         6. Provenance & taint check
  2. Contract HMAC, status & expiry   7. Deterministic PolicyEngine (R0-R6)
  3. Tool/action allowlist (default deny) 8. Approval verification if ESCALATE
  4. Argument schema validation       9. Rate limit + idempotency key
  5. Connector execution (ALLOW only) 10. Secret redaction + hash-chained audit
        │
        ├── ALLOW ──▶ Authorized Connector (Synthetic Mailbox / Gmail read+draft)
        ├── ESCALATE ─▶ ApprovalStore (PENDING -> APPROVED/REJECTED -> EXECUTING -> EXECUTED/FAILED)
        └── DENY / DENY_DUPLICATE ─▶ AuditLog (SHA-256 hash chain + redaction)
```

## Key Modules
- `backend/config.py`: Explicit environment modes and fail-closed production startup validation.
- `backend/auth.py`: Tenant provisioning, RBAC (`admin`, `operator`, `approver`, `auditor`), `bcrypt`/`argon2id` hashing, lockout, sessions, `auth_events`.
- `backend/security_middleware.py`: Correlation IDs, security headers, body limits, rate limiting, safe 500 handler.
- `backend/gateway.py`: Single `ToolGateway.execute(...)` authorization pipeline.
- `backend/connectors.py`: `ToolConnector` ABC, schema validation, SSRF-safe URL validator, secret redaction.
- `backend/contracts.py`: Server-side HMAC-signed `ContractStore` with atomic execution consumption.
- `backend/approvals.py`: `ApprovalStore` with exact-action SHA-256 argument hash binding and atomic state machine.
- `backend/firewall.py`: Deterministic `PolicyEngine` (R0–R6), structured `policy_id`/`reason_code`/`risk_level`/`policy_version`, Unicode/URL/double-base64 normalization.
- `backend/audit.py`: Transactional (`BEGIN IMMEDIATE`) SHA-256 hash-chained `AuditLog`, secret redaction, and `verify_chain()` CLI.
- `backend/migrations.py` & `backend/migrations_pg/001_postgres_schema.sql`: Versioned migrations and PostgreSQL production DDL.
