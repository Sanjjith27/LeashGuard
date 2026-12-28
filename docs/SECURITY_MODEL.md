# Security Model

## Core Invariants
1. **Default Deny**: Unauthenticated requests fail closed (`401`); unauthorized roles fail closed (`403`); unknown tools/actions fail closed (`DENY` / `R1`).
2. **No Client-Controlled Bypass in Production**: `LEASHGUARD_ENV=production` refuses to start with insecure defaults and rejects `firewall_enabled=False` in both the HTTP layer (`403`) and `ToolProxy.call` (`PermissionError`).
3. **Tenant Isolation**: Every user belongs to a server-assigned `tenant_id` derived from the authenticated session, never from request parameters.
4. **Deterministic Enforcement**: All final execution verdicts come from deterministic Python rules (`PolicyEngine`), never from an LLM.
5. **Exact-Action Single-Use Approvals**: Approvals bind to `(tool_name, action_name, canonical_arguments)` via SHA-256 hash and transition atomically (`PENDING -> APPROVED -> EXECUTING -> EXECUTED`).
6. **Monotonic Taint**: Once external data enters a session (`read_email` / `search_emails`), `taint_active` flips to `True` permanently for that session.
7. **Tamper-Evident Redacted Auditing**: Secrets are stripped before persistence and rows are linked via transactional SHA-256 hash chaining.
