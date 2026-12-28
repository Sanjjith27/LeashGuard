# Incident Response Runbook

## 1. Disable a Compromised Connector
- Revoke OAuth access in Google Account Security settings (Gmail).
- Remove/rotate `data/gmail_token.json` and restart the API.

## 2. Revoke Active User Sessions
- Self-service: `POST /api/auth/sessions/revoke-all`
- Admin DB emergency action: `DELETE FROM auth_sessions WHERE user_id = '<id>';` (or truncate `auth_sessions` to force global re-login).

## 3. Revoke Compromised Intent Contracts
- `POST /api/contracts/{contract_id}/revoke`
- All subsequent `ToolGateway.execute` calls using that contract fail closed with `CONTRACT_REVOKED`.

## 4. Rotate Secrets
1. Generate a new `LEASHGUARD_APP_SECRET` (`python -c "import secrets; print(secrets.token_urlsafe(32))"`) and `LEASHGUARD_CANARY_TOKEN`.
2. Update your secret manager / `.env.production` and restart services.
3. Note: rotating `LEASHGUARD_APP_SECRET` invalidates existing contract HMACs — issue fresh contracts afterward.

## 5. Investigate Audit Trail & Integrity
```bash
python -m backend.audit verify --db data/leashguard.db
```
Or call `GET /api/audit/verify` as `admin` or `auditor`. If any `sequence_gap` or `entry_hash_mismatch` is reported, treat the database as compromised, preserve a forensic snapshot immediately, and compare against external backups.

## 6. Contain a Compromised Agent
- Ensure `LEASHGUARD_ENV=production` and `LEASHGUARD_ALLOW_FIREWALL_BYPASS=0`.
- Stop/isolate the agent worker container or disable `LLM_API_KEY`.

## 7. Recover from Database Failure
- Restore the latest verified backup (`restore_sqlite` for SQLite or `pg_restore` for PostgreSQL).
- Run `python -m backend.audit verify` and probe `/health/ready` before re-enabling traffic.
