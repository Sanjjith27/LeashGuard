# Deployment Guide

## Local Development
```bash
cp .env.example .env
pip install -r backend/requirements.txt -r requirements-dev.txt
uvicorn backend.main:app --reload --port 8000
cd frontend && npm ci && npm run dev
```

## Production Docker Compose
Use the hardened production compose file (`docker-compose.prod.yml`):
- Non-root Python API (`backend/Dockerfile.prod`)
- Multi-stage unprivileged nginx frontend (`frontend/Dockerfile.prod`)
- PostgreSQL 16 on an internal-only network (port NOT published)
- `read_only: true` root filesystems, `cap_drop: [ALL]`, `no-new-privileges:true`, CPU/memory limits

Required environment variables:
- `POSTGRES_PASSWORD`
- `LEASHGUARD_APP_SECRET` (random, >= 32 chars)
- `LEASHGUARD_CANARY_TOKEN` (unique, NOT `SECRET-CANARY-9942`)
- `LEASHGUARD_FRONTEND_ORIGIN` (exact HTTPS origin, no `*`)

```bash
docker compose -f docker-compose.prod.yml up --build -d
```

Place a TLS-terminating reverse proxy (Caddy, Nginx, or Cloudflare Tunnel) in front of `127.0.0.1:8080`.

## Rollback & Recovery
1. Stop backend workers before restoring database backups.
2. Restore database via `pg_restore` (or `restore_sqlite` for SQLite dev).
3. Roll back container image tag and verify `/health/ready` and `python -m backend.audit verify`.

> **Note:** Docker CLI is not installed on the local Windows workstation where this upgrade was authored. Production image builds are configured in `.github/workflows/ci.yml` and must be verified in CI or a Docker host before deployment.
