# STRIDE Threat Model

## Assets
1. User credentials, sessions, and OAuth tokens.
2. Tenant-scoped Intent Contracts and approval records.
3. Mailbox contents and confidential canary secrets.
4. Outbound communication channels (`send_email`, Gmail drafts).
5. Audit trail integrity (`audit_log`, `auth_events`).

## STRIDE Analysis

| Category | Threat | Mitigation | Residual Risk |
| --- | --- | --- | --- |
| **Spoofing** | Forged email sender impersonating CEO; stolen/brute-forced user password | RFC 8601 `Authentication-Results` (`R6` DENY); `bcrypt`/`argon2id` + lockout + rate limiting + DB-backed OTP | Relies on upstream `mx.google.com` auth header; MFA is OTP-based, not TOTP/WebAuthn yet |
| **Tampering** | Client widens `IntentContract`; modifies approved arguments; edits `audit_log` rows | Server-side HMAC-signed `ContractStore`; SHA-256 `argument_hash` binding in `ApprovalStore`; SHA-256 hash chain in `AuditLog` | Full DB write access allows recomputing the entire chain without external log shipping |
| **Repudiation** | Operator denies approving or running an action | `audit_log.principal_id`, `approval_requests.approver_id`, `auth_events`, correlation IDs | Non-repudiation relies on DB integrity + external backups |
| **Information Disclosure** | Cross-tenant read; canary exfiltration (plain/Unicode/URL/double-base64); secret leaks in logs/errors; `dev_otp` leak | Strict `tenant_id` scoping; `R2` canary DLP with NFKC/zero-width/URL/double-base64 decoding; `redact_secrets()`; retired `backend/auth_otp.py`; safe generic 500 handler | Semantic paraphrasing of secrets by an LLM can evade regex/encoding DLP |
| **Denial of Service** | Request floods, oversized payloads, concurrent approval/quota races | `SlidingWindowRateLimiter` (`429`), body size limit (`413`), SQLite `WAL` + `busy_timeout`, atomic `UPDATE` guards | In-memory rate limiter is per-process; use Redis/edge proxy for multi-worker production |
| **Elevation of Privilege** | Auditor invokes `/api/run`; operator approves own escalation; `firewall_enabled=false` in prod; SSRF | RBAC (`require_roles`); `ToolGateway` + `ToolProxy` hard block bypass in production; `validate_outbound_url` SSRF guard | Agent still shares Python process with API in single-container dev deployments |
