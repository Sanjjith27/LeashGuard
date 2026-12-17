# Roadmap

Scope is split the way the build is: P0 must ship, P1 makes the demo convincing, P2 is the bonus.

## P0 — MVP

- [ ] Synthetic mailbox with 20+ emails and mock documents (`data/seed_data.py`)
- [ ] `read_email`, `search_emails`, `send_email` with SQLite persistence
- [ ] Intent Contract compiler with editable JSON manifest
- [ ] Deterministic policy gate: R0–R5, session taint, recipient passports
- [ ] Immutable `audit_log` with unique idempotency keys
- [ ] Evaluation harness: 10+ benign tasks, 15+ attacks, baseline vs. protected
- [ ] Docker Compose stack and CI smoke test

## P1 — Pro

- [ ] Human-in-the-loop modal showing un-truncated arguments and taint origin
- [ ] Canary secret scanner wired into the outbound path
- [ ] Judge red-team sandbox (inject email, toggle firewall, watch the trail)
- [ ] Attack Trail timeline with per-rule badges
- [ ] Benchmark dashboard: ASR, benign utility, utility under attack, latency

## P2 — Bonus

- [ ] Blind Agent Mode: tokenize PII with provenance passports
- [ ] Block unauthorized sends before re-hydration
- [ ] Two-email split-payload demo scenario
- [ ] Optional AgentDojo comparability run

## Later

- [ ] Pluggable MCP transport instead of direct tool wrappers
- [ ] Signed contracts and per-tenant policy bundles
- [ ] Postgres audit store and retention policies
- [ ] SSO and role-based approval routing

## Definition of done for v0.1

Every P0 item merged, CI green on `main`, a reproducible Docker demo, and an evaluation table with
measured numbers — including the honest limitations.
