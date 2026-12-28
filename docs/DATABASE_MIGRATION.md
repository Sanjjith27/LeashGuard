# Database Migration & Reliability Guide

## Development (SQLite)
Local development uses SQLite with:
- `PRAGMA foreign_keys = ON`
- `PRAGMA busy_timeout = 5000`
- `PRAGMA journal_mode = WAL`
- Versioned forward-only migrations in `backend/migrations.py` (`schema_migrations` table).

Run migrations programmatically or check schema version:
```python
from backend.db import connect
from backend.migrations import apply_migrations, database_health

conn = connect("data/leashguard.db")
print(apply_migrations(conn))
print(database_health(conn))
```

## Production (PostgreSQL)
A production PostgreSQL schema with foreign keys, `CHECK` constraints, `UNIQUE` idempotency/approval constraints, `TIMESTAMPTZ` UTC timestamps, `JSONB` columns, and indexes is provided at:

`backend/migrations_pg/001_postgres_schema.sql`

### Apply on PostgreSQL
```bash
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f backend/migrations_pg/001_postgres_schema.sql
```

> **Verification status:** SQLite migrations, legacy upgrades, uniqueness constraints, rollback, and online backup/restore are verified by `tests/test_migrations_m4.py`. Executing the PostgreSQL DDL against a live PostgreSQL server has **not** yet been run in this local environment because PostgreSQL is not installed locally.

## Backup & Restore

### SQLite (Online, WAL-safe)
```python
from backend.migrations import backup_sqlite, restore_sqlite

backup_sqlite("data/leashguard.db", "backups/leashguard-2026-12-28.db")
restore_sqlite("backups/leashguard-2026-12-28.db", "data/leashguard.db")
```

### PostgreSQL
```bash
# Backup
pg_dump --format=custom --file=leashguard-$(date +%Y%m%d).dump "$DATABASE_URL"

# Restore into a clean target database
pg_restore --clean --if-exists --dbname="$TARGET_DATABASE_URL" leashguard-YYYYMMDD.dump
```

Always verify backups by restoring into a staging database and checking row counts and audit hash-chain integrity before relying on them in production.
