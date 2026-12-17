# Changelog

All notable changes to this project are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Repository scaffold: package layout, FastAPI skeleton, synthetic seed script, evaluation corpus
  placeholder and CI workflow.
- Frozen data contracts in `backend/schemas.py` (`IntentContract`, `DataPassport`,
  `ToolCallAudit`).
- Project policies: MIT license, security policy, Contributor Covenant code of conduct and the
  five-member contributing plan.
- Documentation for the architecture, threat model and roadmap.

### Implemented — Member 1 (policy engine and audit)

- `backend/firewall.py`: deterministic rules R0–R5 (duplicate idempotency key, tool allow-list,
  canary secret scanner, attachment policy, recipient allow-list and provenance, outbound quota),
  monotonic taint register and Data Passport registry.
- `backend/audit.py`: append-only `audit_log` writer with canonical JSON arguments, lookups by
  audit id and idempotency key, pending-approval queue and HITL verdict resolution.
- `backend/proxy.py`: out-of-band tool proxy — the only path from the agent to a tool. Every call is
  evaluated before execution, audited, and only an `ALLOW` reaches the mailbox.
- `backend/vault.py`: Blind Agent Mode tokenizer with provenance-bound re-hydration.
- `backend/main.py`: `/api/run` now routes through the proxy and returns the Attack Trail;
  `/api/approve` resolves escalations; new `/api/logs` returns the immutable trail.
- `scripts/demo_firewall.py`: end-to-end demo that asserts zero messages reach `evil.test`.
- 44 new tests covering every rule, the audit store, the vault and the proxy.

### Planned

- Agent runtime with the real LLM tool-calling loop.
- Automated ASR / utility / latency benchmark harness.
- Full synthetic corpus (20+ emails, 10+ benign tasks, 15+ attacks).
