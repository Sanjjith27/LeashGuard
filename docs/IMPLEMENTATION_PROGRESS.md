# LeashGuard Implementation Progress

Tracking every milestone from Phase Zero audit through production hardening, with verified test status and PR history.

| Milestone | Scope | Branch / PR | Status | Tests Verified |
| --- | --- | --- | --- | --- |
| M0 | Repository audit & baseline checks | `docs/repository-audit` (PR #18) | Completed | Baseline: 229 pytest pass, 28 vitest pass, tsc/build pass |
| M1 | Config validation, remove `auth_otp.py`, auth/RBAC/tenant isolation, API hardening | `feat/m1-auth-rbac-hardening` (PR #19) | Completed | 92/92 M1+API+feature+audit tests pass; ruff clean |
| M2 | Centralized `ToolGateway` & production bypass removal | `feat/m2-tool-gateway` | Completed | 39/39 gateway+proxy tests pass; ruff clean |
| M3 | Server-authorized Intent Contracts & atomic HITL approvals | `feat/m3-contracts-approvals` | Completed | 5/5 M3 contract+approval+race tests pass; ruff clean |
| M4 | Database reliability, PostgreSQL support & migrations | `feat/m4-database-migrations` | Completed | Verified in test_migrations_m4.py (SQLite); PG DDL ready |
| M5 | Provenance & deterministic policy engine hardening | `feat/m5-provenance-policy-hardening` | Completed | 47/47 policy+firewall+schema tests pass; ruff clean |
| M6 | Secure connectors, tamper-evident audit log & observability | `feat/m6-audit-chain-connectors` | Completed | 22/22 audit+chain+Gmail tests pass; ruff clean |
| M7 | Frontend production upgrade | `feat/m7-frontend-hardening` | Completed | 28/28 vitest pass, tsc pass, vite build pass |
| M8 | Adversarial evaluation framework & research report | `feat/m8-eval-framework` | Completed | 9/9 eval tests, 6/6 holdout blocked, 9/9 eval gate checks pass |
| M9 | Docker, CI/CD hardening & complete documentation | `feat/m9-docker-ci-docs` | Completed | Static review + full docs; Docker build runs in CI (no local Docker CLI) |
