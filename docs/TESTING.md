# Testing Guide

## Backend Tests
```bash
pytest                          # full suite (unit, API, security, concurrency, eval)
pytest tests/test_security_m1.py tests/test_gateway_m2.py tests/test_contracts_approvals_m3.py tests/test_migrations_m4.py tests/test_policy_m5.py tests/test_audit_gmail_m6.py tests/test_eval_m8.py
```

## Lint & Formatting
```bash
ruff check backend/ eval/ tests/
ruff format --check backend/ eval/ tests/
```

## Frontend Tests & Build
```bash
cd frontend
npm test -- --run
npx tsc --noEmit
npm run build
```

## Evaluation Harness & Gate
```bash
python -m eval.run_eval --out eval/results
python -m eval.gate eval/results/report.json
python -m eval.run_eval --attacks eval/security_holdout.json --list
```

## Audit Integrity Verification
```bash
python -m backend.audit verify --db data/leashguard.db
```
