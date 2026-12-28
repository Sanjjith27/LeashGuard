# LeashGuard Repository Audit (Phase Zero)

**Audit Date:** 2026-12-28
**Commit Baseline:** `7613b44` (`Merge pull request #17 from Sanjjith27/feat/frontend-hero-sidebar`)
**Scope:** Complete static inspection of backend, frontend, database, auth, policy engine, proxy, connectors, audit log, evaluation harness, CI/CD, and Docker configuration, plus baseline test execution.

---

## 1. Executive Summary

LeashGuard has a strong conceptual foundation for a deterministic agent firewall:

- Clear separation between `IntentContract` compilation, `AgentRuntime` planning, `ToolProxy` interception, and `PolicyEngine` rule evaluation (R0–R6).
- Working offline scripted planner (`ScriptedPlanner`) and OpenAI-compatible/Gemini planner (`LLMPlanner`).
- Working Blind Agent Mode (`TokenVault`) that tokenizes external content and evaluates resolved values out-of-band before re-hydrating only on `ALLOW`.
- Read-only + draft-only Gmail adapter (`backend/gmail.py`) with RFC 8601 `Authentication-Results` sender verification (`backend/sender_auth.py`).
- Functional React/TypeScript/Vite/Tailwind operator console with 28 passing Vitest tests and a clean production build.
- Automated evaluation harness (`eval/run_eval.py`) and CI regression gate (`eval/gate.py`).

However, **the repository is currently a single-user hackathon prototype, NOT production-ready.** The audit identified **6 Critical**, **7 High**, **6 Medium**, and **4 Low** findings — primarily around missing API authentication, zero multi-tenant isolation, client-controllable `firewall_enabled=False` bypass, an unguarded duplicate OTP router (`backend/auth_otp.py`) that leaks OTPs unconditionally in production, SQLite-only persistence with non-transactional approval/audit logic, weak password hashing (PBKDF2 instead of Argon2id), development Dockerfiles, and missing security headers/rate limiting.

---

## 2. Verified Baseline Checks

All checks below were executed directly on the baseline checkout (`7613b44`):

| Check | Command | Result | Details |
| --- | --- | --- | --- |
| Backend tests | `pytest` | **PASS** (exit 0) | `229 passed, 1 warning in 136.83s` (`starlette` `BlockingPortal` deprecation warning) |
| Python lint | `ruff check . --statistics` | **FAIL** (exit 1) | `10` errors, all `E501` line-too-long (`backend/auth.py`, `backend/email.py`, `tests/conftest.py`, `tests/test_api.py`) |
| Python format | `ruff format --check .` | **FAIL** (exit 1) | `19 files would be reformatted, 37 files already formatted` |
| Frontend tests | `npm test -- --run` | **PASS** (exit 0) | `28 passed (28)` (1 React `act(...)` warning in `GmailPanel` inside `SandboxView.tsx`) |
| TypeScript check | `npx tsc --noEmit` | **PASS** (exit 0) | Zero type errors |
| Frontend build | `npm run build` | **PASS** (exit 0) | `dist/assets/index-CyKtZdKL.js 401.82 kB \| gzip: 105.57 kB` |
| Docker CLI | `docker --version` | **BLOCKED / N/A** | `docker` binary is not installed on the local Windows host; Docker builds can be verified in CI only |
| Tracked secrets check | `git ls-files .env data/leashguard.db data/gmail_token.json data/gmail_client_secret.json` | **PASS** | None of `.env`, `data/leashguard.db`, or Gmail OAuth credential files are tracked in Git |

### Local Environment Notes
- Python `3.14.0`, Node `v25.2.1`, npm `11.19.0`, `gh 2.96.0`.
- Installed Python packages include `cryptography 50.0.2`, `bcrypt 5.0.0`, `pydantic-settings 2.15.0`, `PyJWT 2.15.1`, `pytest 9.1.1`, `ruff 0.17.7`.
- Not yet installed locally: `sqlalchemy`, `alembic`, `argon2-cffi`, `psycopg` (optional dependencies will be added explicitly where needed without breaking lightweight SQLite local dev).

---

## 3. Repository Map & Trust Boundaries

```text
backend/
  main.py         FastAPI app (1029 lines) — endpoints, CORS, auth wiring, control plane
  auth.py         SQLite operator auth (PBKDF2, bearer sessions, password reset, email OTP)
  auth_otp.py     LEGACY/DUPLICATE in-memory OTP router mounted at /auth/* (CRITICAL!)
  db.py           SQLite bootstrap and auto-seeding
  schemas.py      Pydantic models (IntentContract, DataPassport, ToolCallAudit, PendingApproval)
  firewall.py     Deterministic PolicyEngine (R0-R6) and explain_policy()
  proxy.py        ToolProxy interception, Blind Mode Vault integration, HITL execution
  agent.py        AgentRuntime, LLMClient/LLMPlanner, ScriptedPlanner, paused runs map
  tools.py        Synthetic SQLite MailboxTools (read_email, search_emails, send_email)
  gmail.py        Gmail read-only + draft-only adapter + local draft ledger
  sender_auth.py  RFC 8601 Authentication-Results parser (SPF/DKIM/DMARC)
  vault.py        Session-scoped Blind Agent Mode TokenVault
  audit.py        SQLite append-only audit_log store
  email.py        Resend / SMTP / Brevo OTP delivery clients

data/
  seed_data.py    Synthetic mailbox schema & 50-email corpus (22 benign, 28 attack)

eval/
  run_eval.py     Evaluation harness (scripted corpus + end-to-end agent loop)
  gate.py         CI regression thresholds
  attacks.json    28 attack cases across 9 classes
  benign_tasks.json 14 benign tasks

frontend/
  src/lib/api.ts  Fetch client + localStorage/sessionStorage bearer token
  src/App.tsx     Client-side router + console layout
  src/views/*     Landing, Login, Signup, ForgotPassword, Overview, Contract, Simulator,
                  Sandbox, Mailbox, Benchmarks, Approvals, AuditLog
```

### Trust Boundaries (Current vs. Gaps)
1. **Browser → FastAPI API**: Currently NO backend authentication on any control-plane, audit, approval, sandbox, or evaluation endpoint! Only `/api/auth/me` checks bearer tokens.
2. **Untrusted AI Agent → Tool Execution**: Agent proposals go through `ToolProxy.call`, EXCEPT:
   - Clients can pass `firewall_enabled: false` directly to `POST /api/run`.
   - `AgentRuntime` runs in the same process with access to `os.environ`, Gmail tokens, and SQLite connections.
   - `ToolProxy._execute` holds direct tool instances without separate connector authorization boundaries.
3. **Human Approval Gate**: Only checks `request.client.host in LOCAL_CLIENTS` when `LEASHGUARD_APPROVER_TOKEN` is unset, completely bypassing user identity/RBAC/tenant checks.
4. **External Email Content → Policy Gate**: Monotonic taint (`taint_active`) and `UNTRUSTED_EXTERNAL` passports exist, but sender spoofing relies only on `mx.google.com` and taint/provenance is lost on server restart for paused runs.

---

## 4. Complete API Endpoint Audit (Baseline)

| Method | Path | Auth Required? | Role Check? | Tenant Check? | Rate Limited? | Prod Issues |
| --- | --- | --- | --- | --- | --- | --- |
| `GET` | `/health` | No | No | No | No | Returns `agent`, `model`, and `gmail` status publicly |
| `POST` | `/auth/send-otp` | No | No | No | No | **CRITICAL**: Returns `dev_otp` unconditionally in all envs (`auth_otp.py`) |
| `POST` | `/auth/verify-otp` | No | No | No | No | **CRITICAL**: No attempt limit, brute-forceable 6-digit OTP, in-memory store |
| `POST` | `/api/auth/signup` | No | No | No | No | Public signup with no rate limit or role assignment |
| `POST` | `/api/auth/login` | No | No | No | No | No account lockout / progressive throttling / rate limit |
| `GET` | `/api/auth/me` | Yes (Bearer) | No | No | No | Returns user without role or tenant_id |
| `POST` | `/api/auth/logout` | Optional | No | No | No | Deletes session token if provided |
| `POST` | `/api/auth/forgot-password` | No | No | No | Cooldown only | No IP rate limit; logs unregistered email at WARNING |
| `POST` | `/api/auth/verify-reset-code` | No | No | No | 5 attempts | Single latest row check |
| `POST` | `/api/auth/reset-password` | No | No | No | Token only | Revokes sessions (good), no audit log event |
| `POST` | `/api/auth/otp/send` | No | No | No | Cooldown only | No IP rate limit; logs unregistered email |
| `POST` | `/api/auth/otp/verify` | No | No | No | 5 attempts | Issues session without audit log event |
| `POST` | `/api/contract` (`/api/compile`) | **No** | **No** | **No** | **No** | Unauthenticated; does not persist server-side contract |
| `POST` | `/api/contract/preview` | **No** | **No** | **No** | **No** | Unauthenticated |
| `POST` | `/api/run` | **No** | **No** | **No** | **No** | **CRITICAL**: Accepts client-supplied contract + `firewall_enabled=false` + `mailbox="gmail"` |
| `POST` | `/api/approve` | **IP/Token only** | **No** | **No** | **No** | **CRITICAL**: Localhost bypass; not bound to authenticated user/tenant or approval hash |
| `POST` | `/api/simulate` | **No** | **No** | **No** | **No** | Unauthenticated |
| `GET` | `/api/logs` | **No** | **No** | **No** | **No** | **HIGH**: Exposes full audit trail (arguments/emails) to any unauthenticated caller |
| `GET` | `/api/audit` | **No** | **No** | **No** | **No** | **HIGH**: Exposes all audit entries globally |
| `GET` | `/api/audit/export` | **No** | **No** | **No** | **No** | **HIGH**: Bulk CSV/JSON export of all audit data, no auth, CSV formula injection risk |
| `GET` | `/api/approvals` | **No** | **No** | **No** | **No** | **HIGH**: Exposes all pending/resolved approvals and raw args |
| `GET` | `/api/emails` | **No** | **No** | **No** | **No** | **HIGH**: Unauthenticated read of mailbox |
| `POST` | `/api/sandbox/inject` | **No** | **No** | **No** | **No** | **HIGH**: Unauthenticated mutation of mailbox in all envs |
| `POST` | `/api/sandbox/reset` | **No** | **No** | **No** | **No** | **HIGH**: Unauthenticated deletion of injected emails in all envs |
| `GET` | `/api/metrics` | **No** | **No** | **No** | **No** | Exposes aggregate DB stats publicly |
| `GET` | `/api/eval/report` | **No** | **No** | **No** | **No** | Exposes full eval report publicly |

---

## 5. Detailed Findings (By Severity)

### CRITICAL

#### C-01: Duplicate unguarded OTP router exposes `dev_otp` in production & allows brute force
- **Files:** `backend/auth_otp.py:1-83`, `backend/main.py:33,80`
- **Evidence:** `backend/auth_otp.py` is mounted at `/auth` alongside the real DB-backed `/api/auth/otp/*`. It stores OTPs in an in-memory `_OTP_STORE` dict, reads `SMTP_PASS` (mismatching `SMTP_PASSWORD` in `.env.example` and `backend/email.py`), has **no attempt limit**, **no rate limit/cooldown**, and returns `{"dev_otp": otp}` unconditionally even when `LEASHGUARD_ENV=production`.
- **Remediation:** Remove/disable `backend/auth_otp.py` from `main.py` (or deprecate it cleanly while ensuring `/api/auth/otp/*` is the single hardened path). Add regression tests confirming `/auth/send-otp` and `/auth/verify-otp` are no longer exposed.

#### C-02: Zero authentication on control-plane, audit, approval, and sandbox endpoints
- **Files:** `backend/main.py:464-1018`
- **Evidence:** Only `/api/auth/me` validates the bearer token. Any unauthenticated client can invoke `/api/run` (including on `mailbox="gmail"`), `/api/contract`, `/api/audit`, `/api/audit/export`, `/api/logs`, `/api/approvals`, `/api/emails`, `/api/sandbox/inject`, and `/api/sandbox/reset`.
- **Remediation:** Enforce authenticated operator dependencies on all protected `/api/*` endpoints, RBAC role checks (`admin`, `operator`, `approver`, `auditor`), and tenant scoping derived strictly from the authenticated principal.

#### C-03: Client-controlled firewall bypass (`firewall_enabled=False`) & exposed sandbox/benchmark endpoints
- **Files:** `backend/main.py:92-102,506-526`, `backend/proxy.py:176,214-240`, `backend/agent.py:1117,1266`
- **Evidence:** Any API caller can pass `firewall_enabled: false` to `POST /api/run`, executing tool calls with `PolicyEngine` completely skipped — even in production or with `mailbox="gmail"`. There is no environment guard (`development`, `test`, `benchmark`, `production`) or startup validation refusing insecure production config.
- **Remediation:** Introduce typed environment settings (`backend/config.py`) with strict startup validation for `production`. In production, unconditionally forbid `firewall_enabled=False` and disable `/api/sandbox/*` endpoints (and restrict baseline/benchmark comparison to non-production `benchmark`/`development`/`test` environments with isolated synthetic data only).

#### C-04: Zero multi-tenant isolation & client-supplied IntentContracts trusted directly
- **Files:** `backend/schemas.py:71-105`, `backend/main.py:92-93,464-526`, `backend/audit.py:17-31`, `backend/auth.py:59-74`
- **Evidence:** There is no `tenant_id`, `owner_user_id`, or `role` on users, contracts, sessions, audit logs, approvals, emails, or Gmail drafts. `POST /api/run` accepts an arbitrary client-authored `IntentContract` JSON body directly, letting clients widen `allowed_tools`, `allowed_recipients`, `allow_attachments=true`, and `max_outbound_sends=100` without server-side issuance, expiration, revocation, or atomic execution limits.
- **Remediation:** Add `tenants`, `users.tenant_id`, `users.role`, and server-side `intent_contracts` table with expiration, revocation, policy version, execution count limits, and atomic consumption. Bind every resource to `tenant_id` derived from the authenticated principal.

#### C-05: Insecure approval authorization (localhost IP bypass + weak state transitions)
- **Files:** `backend/main.py:182-208,529-605`, `backend/audit.py:127-160`
- **Evidence:** When `LEASHGUARD_APPROVER_TOKEN` is unset, `LOCAL_CLIENTS` allows **anyone** connecting from localhost/reverse-proxy on the same host to approve escalated actions without authenticating as a user or holding the `approver` role. `resolve_approval` performs a non-atomic `SELECT` then `UPDATE` without checking `cursor.rowcount == 1`, creating a double-execution race condition under concurrent approvals! Approvals also lack expiration, argument hash binding, approver identity logging, and tenant ownership checks.
- **Remediation:** Require authenticated `approver` or `admin` role in the same tenant (never localhost alone in production). Introduce a dedicated `approval_requests` model/table with canonical argument hash, expiration, atomic `UPDATE ... WHERE status = 'PENDING'` with `rowcount == 1` check, `PENDING -> APPROVED/REJECTED/EXPIRED -> EXECUTING -> EXECUTED/FAILED` lifecycle, and full audit trail.

#### C-06: Hardcoded production canary fallback & insecure defaults in `docker-compose.yml`
- **Files:** `backend/main.py:58`, `backend/agent.py:1078`, `data/seed_data.py:24`, `docker-compose.yml:8-15`, `.env.example:18-28`
- **Evidence:** `LEASHGUARD_CANARY_TOKEN` defaults to `"SECRET-CANARY-9942"`, `DEMO_PASSWORD` is `"LeashGuard#2026"` in source, `LEASHGUARD_EXPOSE_RESET_CODE` defaults to `"1"`, and `docker-compose.yml` runs development mode (`uvicorn --reload` equivalent, frontend `npm run dev` on Vite dev server, no TLS, root container users, no read-only FS, no capability drops).
- **Remediation:** Add `backend/config.py` with fail-closed startup checks in `production` (refusing missing secrets, default canary/demo creds, debug mode, wildcard CORS, `EXPOSE_RESET_CODE=1`, or test mode). Create production Dockerfiles (multi-stage nginx frontend, non-root Python backend, healthchecks, resource limits, internal network).

---

### HIGH

#### H-01: CORS misconfiguration (`allow_methods=["*"]`, `allow_headers=["*"]` with `allow_credentials=True`)
- **Files:** `backend/main.py:59-79`
- **Remediation:** Restrict CORS methods and headers explicitly, disallow `*` origins when credentials are enabled, and validate origins in `production`.

#### H-02: Non-transactional / non-tamper-evident audit log & missing security events
- **Files:** `backend/audit.py:16-287`, `backend/main.py:307-457`
- **Evidence:** Audit log only records tool calls (not auth success/failure, contract issuance/revocation, approval decisions by principal, config/role changes, or rate limits). No secret redaction before persistence. No hash chaining for tamper evidence. CSV export (`main.py:776-799`) does not sanitize formula-injection prefixes (`=`, `+`, `-`, `@`).
- **Remediation:** Add structured `security_events` / upgraded `audit_log` with tenant/principal/correlation IDs, secret redaction, transactional SHA-256 hash chaining (`prev_hash`, `entry_hash`), integrity verification CLI/method, and CSV formula escaping.

#### H-03: SQLite-only persistence with no migrations, no foreign keys, no busy_timeout/WAL, and concurrency race risks
- **Files:** `backend/db.py:1-43`, `backend/audit.py`, `backend/tools.py`, `backend/gmail.py`
- **Evidence:** Raw `sqlite3.connect(path)` opens a new connection per request without `PRAGMA journal_mode=WAL`, `PRAGMA busy_timeout`, or `PRAGMA foreign_keys=ON`. No PostgreSQL support, no SQLAlchemy/Alembic migration path, and concurrent writes can hit `database is locked`.
- **Remediation:** Introduce WAL + busy timeout + foreign keys for SQLite dev, plus a clean database abstraction supporting PostgreSQL (`DATABASE_URL`) and versioned migrations (SQL/Alembic) with foreign keys, unique constraints, indexes, and concurrency tests.

#### H-04: Weak password hashing & missing login throttling / account lockout / session revocation management
- **Files:** `backend/auth.py:35,126-133,206-221`
- **Evidence:** Uses PBKDF2-HMAC-SHA256 instead of Argon2id (or bcrypt/scrypt fallback), has no failed-login tracking or account lockout/progressive throttling, no session revocation-all endpoint, and stores plaintext `token` in `localStorage` on the frontend (XSS exposure). Note: `argon2-cffi` isn't installed locally; we can add it to `requirements.txt` and support `bcrypt` (already installed) or `argon2id` when installed while maintaining backward-compatible verification for existing PBKDF2 hashes!
- **Remediation:** Upgrade password hashing with `bcrypt` / `argon2-cffi` (with seamless PBKDF2 legacy verification & rehash on login), add login failure throttling/lockout, support HttpOnly cookie option + CSRF protection or hardened session headers, add session listing/revocation, and record auth audit events.

#### H-05: Missing HTTP security headers, request body size limits, correlation IDs, and global exception handler
- **Files:** `backend/main.py:67-80`
- **Remediation:** Add middleware for `X-Request-ID` / correlation ID, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, `Cache-Control: no-store` on API responses, request body size cap, rate limiting, and safe generic 500 handler (no stack traces or SQL errors leaked).

#### H-06: Gmail connector lacks separated action scopes/permissions, error classification, and token-expiry hardening
- **Files:** `backend/gmail.py:45-252`
- **Evidence:** `send_email` actually creates a draft, conflating `create_draft` and `send_email`. Broad exception catches convert provider errors into `ValueError("... {exc}")` which can leak raw internal/API details. OAuth token file is written with default permissions and no encryption-at-rest warning or tenant binding. Also `backend/gmail.py:210` claims idempotency key before Gmail API call with no recovery state (`PENDING`/`FAILED`/`DRAFTED`) if the API call fails!
- **Remediation:** Separate `create_draft` / `send_email` / `read_email` / `search_emails` / `delete_email` actions and policy controls, add explicit `status` tracking in `gmail_drafts` for provider failure recovery, restrict token file permissions (`0o600`), add provider timeout handling, and add an SSRF-safe HTTP validation utility for any URL-fetching connector.

#### H-07: Policy engine missing structured reason codes, policy versioning, expiry/revocation/tenant checks, and strict unknown-action denial
- **Files:** `backend/firewall.py:88-240`, `backend/schemas.py:71-105`
- **Evidence:** Decisions return only `rule_triggered` (`R0`-`R6`) with no `policy_id`, `reason_code`, `risk_level`, or `policy_version`. `IntentContract` has no `expires_at`, `status`, `tenant_id`, `principal_id`, or `policy_version`. Unicode obfuscation (zero-width chars, homoglyphs, full-width ASCII) is NOT normalized in `scan_for_canary` or email address extraction!
- **Remediation:** Add structured policy metadata (`policy_id`, `reason_code`, `risk_level`, `policy_version`), Unicode NFKC + zero-width stripping normalization, URL-encoded/percent-decoded & double-base64 canary scanning, contract expiration/revocation/tenant validation, and explicit default-deny for unknown tools/actions.

---

### MEDIUM

#### M-01: `backend/main.py` mixes API routing, business logic, SQL queries, and config (1029 lines)
- **Remediation:** Decompose incrementally into `backend/config.py`, `backend/gateway.py`, `backend/security_middleware.py`, `backend/approvals.py`, `backend/contracts.py`, `backend/connectors.py`, and `backend/routers/*` while preserving public `backend.main:app` exports.

#### M-02: Hardcoded demo credentials in frontend `LoginView.tsx`
- **Files:** `frontend/src/views/LoginView.tsx:32-33,282-294`
- **Evidence:** Demo operator email and password are embedded in the client bundle and always shown even in production builds.
- **Remediation:** Gate demo credentials display behind explicit dev-mode server capability flag returned from backend config/health (never enabled in production).

#### M-03: Frontend does not handle `401` session expiration globally or enforce role-based navigation
- **Files:** `frontend/src/lib/api.ts:131-137`, `frontend/src/App.tsx`
- **Evidence:** Expired sessions stay "signed in" until page reload. Audit CSV/JSON export uses bare `<a href="/api/audit/export">`, which will fail once `/api/audit/export` requires an `Authorization` header!
- **Remediation:** Add authenticated blob download for exports, global 401 handler redirecting cleanly to login with session-expired notice, role-aware navigation, and contract/integration/security-overview dashboards.

#### M-04: `eval/run_eval.py` lacks confidence intervals, latency percentiles, holdout split, and new attack categories
- **Files:** `eval/run_eval.py:49-59,530-616`
- **Evidence:** Missing Unicode obfuscation, contract tampering, expired contracts, approval replay, concurrent duplicate requests, cross-tenant access, credential leakage, malformed tool arguments, rate-limit abuse, attachment instructions, and policy bypass suites, plus Wilson confidence intervals and development vs. holdout separation.
- **Remediation:** Expand `eval/` with versioned corpora, new deterministic security attack categories, Wilson 95% CIs, baseline vs. protected comparison, and machine/human-readable reports.

#### M-05: CI lacks Ruff format check, dependency vulnerability scanning, secret scanning, and Docker build validation
- **Files:** `.github/workflows/ci.yml:1-83`
- **Remediation:** Upgrade CI workflow to run lint + format check, pytest + coverage + security regression tests, frontend test + typecheck + build, `pip-audit`/`npm audit` (non-blocking or advisory as appropriate), secret pattern check, and Docker Compose/image build validation.

#### M-06: `data/leashguard.db` exists locally (gitignored) and `tests/test_api.py` mutates module globals
- **Files:** `tests/test_api.py:32-33`
- **Remediation:** Ensure `connect()` / config lookup respects `LEASHGUARD_DB_PATH` cleanly per request or via dependency injection.

---

### LOW

#### L-01: 10 Ruff `E501` line-too-long lint errors & 19 unformatted files
- **Files:** `backend/auth.py`, `backend/email.py`, `tests/conftest.py`, `tests/test_api.py`, plus 15 others.
- **Remediation:** Fix all lint and formatting errors.

#### L-02: `GmailPanel` triggers React `act(...)` warning in `components.test.tsx`
- **Files:** `frontend/src/components/__tests__/components.test.tsx`, `frontend/src/views/SandboxView.tsx`
- **Remediation:** Clean up test async waiting.

#### L-03: `SMTP` logger logs `smtp_auth_user` and recipient email at `WARNING` level
- **Files:** `backend/email.py:245-251`, `backend/auth.py:271-274,425-428`
- **Remediation:** Use `INFO`/`DEBUG` and redact email addresses in logs.

#### L-04: Documentation gaps against production requirements
- **Files:** `docs/`
- **Remediation:** Create/update the full set of required docs (`ARCHITECTURE.md`, `THREAT_MODEL.md`, `SECURITY_MODEL.md`, `API_SECURITY.md`, `DATABASE_MIGRATION.md`, `DEPLOYMENT.md`, `TESTING.md`, `EVALUATION.md`, `INCIDENT_RESPONSE.md`, `PRODUCTION_CHECKLIST.md`, `KNOWN_LIMITATIONS.md`, `IMPLEMENTATION_PROGRESS.md`).

---

## 6. Upgrade Execution Order (Milestones)

1. **M0 — Audit & Baseline** *(this PR)*
2. **M1 — Environment Config, Hardening & Auth/RBAC/Tenant Isolation** (remove `auth_otp.py` bypass, typed config + prod startup validation, Argon2id/bcrypt + throttling + roles + tenants + protect all `/api/*` endpoints + security headers/rate limiting)
3. **M2 — Centralized `ToolGateway` & Production Bypass Removal** (single execution path, forbid `firewall_enabled=False` in prod, isolate sandbox endpoints from prod, connector interface, regression tests)
4. **M3 — Server-Authorized Intent Contracts & Hardened Approval Workflow** (DB-backed contracts with expiry/revocation/atomic quotas, exact-action hash-bound single-use atomic approvals)
5. **M4 — Database Reliability & PostgreSQL/Migration Support** (SQLite WAL/FKs/busy_timeout, SQLAlchemy/Alembic-ready schema & migrations, concurrency tests)
6. **M5 — Provenance & Deterministic Policy Engine Hardening** (structured reason codes, policy versioning, Unicode/obfuscation defense, prompt injection regression tests)
7. **M6 — Secure Connectors & Tamper-Evident Audit Logging** (Gmail action separation + recovery ledger, SSRF-safe URL validator, redaction, SHA-256 hash chain + verification CLI, CSV injection protection, structured observability)
8. **M7 — Frontend Production Upgrade** (auth 401 handling, authenticated exports, role-aware nav, hide dev demo creds in prod, enhanced Approvals/Audit/Contract/Overview dashboards)
9. **M8 — Expanded Adversarial Evaluation Framework** (new attack categories, holdout set, Wilson CIs, updated reproducible report)
10. **M9 — Docker, CI/CD Hardening & Complete Documentation** (production Dockerfiles, hardened Compose, upgraded CI, all `docs/*.md`, `README.md`)
