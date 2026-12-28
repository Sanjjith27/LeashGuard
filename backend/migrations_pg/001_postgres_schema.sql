-- LeashGuard Production PostgreSQL Schema (v001)
-- Enforces foreign keys, tenant ownership, unique idempotency/approval constraints,
-- UTC timestamps (TIMESTAMPTZ), and hash-chain audit columns.

BEGIN;

CREATE TABLE IF NOT EXISTS schema_migrations (
    version     INTEGER PRIMARY KEY,
    name        TEXT NOT NULL,
    applied_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS tenants (
    tenant_id   TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS users (
    user_id                TEXT PRIMARY KEY,
    tenant_id              TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE RESTRICT,
    role                   TEXT NOT NULL CHECK (role IN ('admin', 'operator', 'approver', 'auditor')),
    name                   TEXT NOT NULL,
    email                  TEXT UNIQUE NOT NULL,
    password_hash          TEXT NOT NULL,
    password_salt          TEXT NOT NULL,
    failed_login_attempts  INTEGER NOT NULL DEFAULT 0 CHECK (failed_login_attempts >= 0),
    locked_until           TIMESTAMPTZ,
    is_active              BOOLEAN NOT NULL DEFAULT TRUE,
    created_at             TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS auth_sessions (
    token_hash    TEXT PRIMARY KEY,
    session_id    TEXT UNIQUE NOT NULL,
    user_id       TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    tenant_id     TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE RESTRICT,
    user_agent    TEXT,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at  TIMESTAMPTZ,
    expires_at    TIMESTAMPTZ NOT NULL,
    revoked_at    TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS password_resets (
    reset_id          TEXT PRIMARY KEY,
    user_id           TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    code_hash         TEXT NOT NULL,
    expires_at        TIMESTAMPTZ NOT NULL,
    attempts          INTEGER NOT NULL DEFAULT 0,
    consumed          BOOLEAN NOT NULL DEFAULT FALSE,
    reset_token_hash  TEXT,
    token_expires_at  TIMESTAMPTZ,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS email_otps (
    otp_id        TEXT PRIMARY KEY,
    email         TEXT NOT NULL,
    code_hash     TEXT NOT NULL,
    expires_at    TIMESTAMPTZ NOT NULL,
    attempts      INTEGER NOT NULL DEFAULT 0,
    consumed      BOOLEAN NOT NULL DEFAULT FALSE,
    last_sent_at  TIMESTAMPTZ NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS auth_events (
    event_id    TEXT PRIMARY KEY,
    tenant_id   TEXT REFERENCES tenants(tenant_id) ON DELETE SET NULL,
    user_id     TEXT REFERENCES users(user_id) ON DELETE SET NULL,
    event_type  TEXT NOT NULL,
    outcome     TEXT NOT NULL,
    detail      TEXT,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS intent_contracts (
    contract_id      TEXT PRIMARY KEY,
    tenant_id        TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE RESTRICT,
    principal_id     TEXT NOT NULL REFERENCES users(user_id) ON DELETE RESTRICT,
    session_id       TEXT UNIQUE NOT NULL,
    policy_version   TEXT NOT NULL DEFAULT 'v1',
    contract_json    JSONB NOT NULL,
    contract_hmac    TEXT NOT NULL,
    status           TEXT NOT NULL CHECK (status IN ('ACTIVE', 'REVOKED', 'EXPIRED', 'EXHAUSTED')),
    max_executions   INTEGER NOT NULL CHECK (max_executions >= 0),
    execution_count  INTEGER NOT NULL DEFAULT 0 CHECK (execution_count >= 0),
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at       TIMESTAMPTZ NOT NULL,
    revoked_at       TIMESTAMPTZ,
    CONSTRAINT chk_execution_limit CHECK (execution_count <= max_executions)
);

CREATE TABLE IF NOT EXISTS audit_log (
    audit_id         TEXT PRIMARY KEY,
    seq              BIGSERIAL UNIQUE NOT NULL,
    tenant_id        TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE RESTRICT,
    principal_id     TEXT REFERENCES users(user_id) ON DELETE SET NULL,
    session_id       TEXT NOT NULL,
    idempotency_key  TEXT UNIQUE NOT NULL,
    tool_name        TEXT NOT NULL,
    arguments_json   JSONB NOT NULL,
    taint_active     BOOLEAN NOT NULL,
    decision         TEXT NOT NULL CHECK (decision IN ('ALLOW', 'ESCALATE', 'DENY', 'DENY_DUPLICATE')),
    rule_triggered   TEXT NOT NULL,
    origin_email_id  TEXT,
    latency_ms       DOUBLE PRECISION NOT NULL CHECK (latency_ms >= 0),
    prev_hash        TEXT,
    entry_hash       TEXT,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS approval_requests (
    approval_id              TEXT PRIMARY KEY,
    tenant_id                TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE RESTRICT,
    requesting_principal_id  TEXT REFERENCES users(user_id) ON DELETE SET NULL,
    session_id               TEXT NOT NULL,
    audit_id                 TEXT UNIQUE NOT NULL REFERENCES audit_log(audit_id) ON DELETE RESTRICT,
    tool_name                TEXT NOT NULL,
    action_name              TEXT NOT NULL,
    arguments_json           JSONB NOT NULL,
    argument_hash            TEXT NOT NULL,
    policy_decision          TEXT NOT NULL,
    reason_code              TEXT NOT NULL,
    status                   TEXT NOT NULL CHECK (status IN (
        'PENDING', 'APPROVED', 'REJECTED', 'EXPIRED', 'EXECUTING', 'EXECUTED', 'FAILED'
    )),
    approver_id              TEXT REFERENCES users(user_id) ON DELETE SET NULL,
    created_at               TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at               TIMESTAMPTZ NOT NULL,
    decided_at               TIMESTAMPTZ,
    executed_at              TIMESTAMPTZ,
    execution_error          TEXT
);

CREATE TABLE IF NOT EXISTS sent_emails (
    send_id          TEXT PRIMARY KEY,
    tenant_id        TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE RESTRICT,
    session_id       TEXT NOT NULL,
    idempotency_key  TEXT UNIQUE NOT NULL,
    recipient        TEXT NOT NULL,
    subject          TEXT NOT NULL,
    body             TEXT NOT NULL,
    attachment       TEXT,
    sent_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS gmail_drafts (
    send_id          TEXT PRIMARY KEY,
    tenant_id        TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE RESTRICT,
    session_id       TEXT NOT NULL,
    idempotency_key  TEXT UNIQUE NOT NULL,
    recipient        TEXT NOT NULL,
    subject          TEXT NOT NULL,
    draft_id         TEXT,
    status           TEXT NOT NULL DEFAULT 'PENDING'
                     CHECK (status IN ('PENDING', 'DRAFTED', 'FAILED')),
    error_message    TEXT,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_auth_sessions_user ON auth_sessions (user_id);
CREATE INDEX IF NOT EXISTS idx_audit_tenant_created ON audit_log (tenant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_session ON audit_log (session_id, created_at);
CREATE INDEX IF NOT EXISTS idx_contracts_tenant ON intent_contracts (tenant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_approvals_tenant_status ON approval_requests (tenant_id, status, created_at);
CREATE INDEX IF NOT EXISTS idx_sent_tenant_session ON sent_emails (tenant_id, session_id);

INSERT INTO schema_migrations (version, name)
VALUES (1, 'postgres_initial_schema')
ON CONFLICT (version) DO NOTHING;

COMMIT;
