# Roadmap

Scope is split the way the build is: P0 must ship, P1 makes the demo convincing, P2 is the bonus.

## P0 — MVP

- [x] Synthetic mailbox with 20+ emails and mock documents (`data/seed_data.py`) — schema + starter corpus
- [x] `read_email`, `search_emails`, `send_email` with SQLite persistence
- [x] Intent Contract compiler with editable JSON manifest
- [x] Deterministic policy gate: R0–R5, session taint, recipient passports
- [x] Immutable `audit_log` with unique idempotency keys and HITL verdicts
- [ ] Evaluation harness: 10+ benign tasks, 15+ attacks, baseline vs. protected
- [x] Docker Compose stack and CI smoke test

## P1 — Pro

- [x] Human-in-the-loop approval endpoint showing un-truncated arguments and taint origin
- [x] Canary secret scanner wired into the outbound path
- [x] Judge red-team sandbox (inject email, toggle firewall, watch the trail)
- [x] Attack Trail timeline with per-rule badges
- [ ] Benchmark dashboard: ASR, benign utility, utility under attack, latency (UI shell exists)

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
