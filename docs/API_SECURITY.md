# API Security Matrix

All `/api/*` endpoints except authentication initiation require a valid session (`Authorization: Bearer <token>` or `leashguard_session` HttpOnly cookie).

| Method | Path | Auth | Allowed Roles | Tenant Scoped | Notes |
| --- | --- | --- | --- | --- | --- |
| `GET` | `/health/live` | Public | — | — | Minimal process liveness |
| `GET` | `/health/ready` | Public | — | — | DB connectivity check |
| `GET` | `/health` | Public | — | — | Omits internal adapter metadata in prod |
| `POST` | `/api/auth/signup` | Public | — | New tenant | Creates isolated tenant; rate-limited |
| `POST` | `/api/auth/login` | Public | — | — | Account lockout after 5 failures |
| `POST` | `/api/auth/forgot-password` | Public | — | — | Anti-enumeration response |
| `POST` | `/api/auth/verify-reset-code` | Public | — | — | Max 5 attempts |
| `POST` | `/api/auth/reset-password` | Public | — | — | Revokes all sessions |
| `POST` | `/api/auth/otp/send` | Public | — | — | Requires configured email provider |
| `POST` | `/api/auth/otp/verify` | Public | — | — | Max 5 attempts, single-use |
| `GET` | `/api/auth/me` | Required | Any | Yes | Returns `user_id`, `tenant_id`, `role` |
| `POST` | `/api/auth/logout` | Optional | Any | — | Deletes session + clears cookie |
| `GET` | `/api/auth/sessions` | Required | Any | Yes (self) | Lists active sessions |
| `DELETE` | `/api/auth/sessions/{id}` | Required | Any | Yes (self) | Revokes one session |
| `POST` | `/api/auth/sessions/revoke-all` | Required | Any | Yes (self) | Revokes all sessions |
| `POST` | `/api/contract` / `/api/compile` | Required | `admin`, `operator` | Yes | Persists HMAC-signed contract |
| `GET` | `/api/contracts` | Required | Any | Yes | Lists tenant contracts |
| `POST` | `/api/contracts/{id}/revoke` | Required | `admin`, `operator` | Yes | Revokes tenant contract |
| `POST` | `/api/contract/preview` | Required | `admin`, `operator`, `auditor` | Yes | Pure dry-run |
| `POST` | `/api/simulate` | Required | Any | Yes | Pure evaluation |
| `POST` | `/api/run` | Required | `admin`, `operator` | Yes | `firewall_enabled=false` blocked in prod (`403`) |
| `POST` | `/api/approve` | Required | `admin`, `approver` | Yes | Optional `X-Approver-Token` defense-in-depth |
| `GET` | `/api/logs` | Required | Any | Yes | Tenant-scoped session trail |
| `GET` | `/api/audit` | Required | Any | Yes | Filtered, paginated |
| `GET` | `/api/audit/export` | Required | Any | Yes | Authenticated download; CSV formula-safe |
| `GET` | `/api/audit/verify` | Required | `admin`, `auditor` | Yes | Hash-chain verification |
| `GET` | `/api/approvals` | Required | Any | Yes | Pending + resolved approvals |
| `GET` | `/api/emails` | Required | Any | Yes + `__shared__` | Tenant mailbox |
| `POST` | `/api/sandbox/inject` | Required | `admin`, `operator` | Yes | Disabled in prod (`403`) |
| `POST` | `/api/sandbox/reset` | Required | `admin`, `operator` | Yes | Disabled in prod (`403`) |
| `GET` | `/api/metrics` | Required | Any | Yes | Tenant live counts + eval report |
| `GET` | `/api/eval/report` | Required | Any | — | Generated eval report |
| `POST` | `/auth/send-otp`, `/auth/verify-otp` | **Removed** | — | — | Retired (`404`; module returns `410`) |
