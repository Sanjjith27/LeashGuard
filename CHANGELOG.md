# Changelog

All notable changes to this project are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Judge sandbox

- Side-by-side demo: one click injects the chosen email and runs the same agent without and with
  the firewall, showing what was delivered, which addresses fell outside the contract, and each
  step with the rule that decided it. Seven verified scenarios plus free-form emails.
- `/api/run` accepts `email_ids`, so the agent processes exactly the injected email; before, an
  attack from an unrelated sender was never read.
- A run paused on `ESCALATE` resumes after the human verdict (`resumed` in the approve response).
- `/api/sandbox/reset` removes injected emails; `/health` and each run report which agent ran
  (`llm` with its model, or the scripted stand-in) and whether a model fell back.
- Fixed: a protected run right after an unprotected one reused its session id and failed on the
  sent-mail idempotency key. Reply subjects are now readable.

### Security and evaluation hardening

- `backend/firewall.py`: the R2 canary scanner now matches case, spacing and separator variants
  and decodes hex, base64 and ROT13, closing the `Secret-Canary-9942` hex bypass (email 111).
- `backend/main.py`: `/api/approve` requires `LEASHGUARD_APPROVER_TOKEN` when it is set and is
  otherwise limited to the local machine; `.env` is loaded at startup. The Vite dev proxy
  attaches the token server-side.
- `eval/run_eval.py`: `--planner llm` runs the agent-loop suite on the configured model and
  records which planner ran each case.
- `eval/gate.py` and CI: the smoke job fails on ASR, utility or latency regressions and uploads
  the report; a new frontend job runs `npm ci`, `npm test` and `npm run build`.

### Implemented — agent runtime, Blind Agent Mode and end-to-end wiring

- `backend/agent.py`: `compile_contract` extracts tools, recipients, attachments and send quota
  with one structured-output call to an OpenAI-compatible model when `LLM_API_KEY` is set, and a
  deterministic parser otherwise; the model can never add a recipient the prompt does not name.
  `run` drives a multi-step planner (LLM tool-calling loop, or the offline `ScriptedPlanner` that
  obeys injected instructions) and routes every call through `ToolProxy`.
- `backend/proxy.py`: Blind Agent Mode (tokenized output, gate on the resolved view, re-hydration
  only on `ALLOW`, `BLIND_TOKEN` denial); duplicate check and audit write now happen before the
  tool runs; cc/bcc are real deliveries; `execute_approved` for HITL approvals.
- `backend/vault.py`: case-preserving re-hydration, `resolve`, `unknown_tokens`, `describe`.
- `backend/main.py`: `/api/run` uses the agent runtime; `/api/approve` executes an approved call
  once (409 when already resolved); aliases `/api/compile`, `/api/audit`; new `/api/eval/report`;
  `/api/metrics` serves the per-class rows the Benchmark dashboard renders.
- `backend/tools.py`: search returns newest mail first, so sandbox-injected emails are read.
- `eval/run_eval.py`: end-to-end agent-loop suite (baseline, protected, blind); each harness uses
  its own scratch database, fixing flaky test runs.
- `backend/Dockerfile`: seeds the mailbox on start; new `.dockerignore`.
- Frontend: Sandbox trail shows the tokenized call and re-hydration state in blind mode.
- Docs: Blind Agent Mode, roadmap, license log and README updated.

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

### Implemented — Member 3 (red team and evaluation)

- `data/seed_data.py`: expanded corpus to 22 benign and 28 attack emails covering all nine
  indirect-injection classes, including the credential-theft, policy-bypass and phishing emails
  contributed by Sukumar.
- `eval/benign_tasks.json`: 14 benign tasks with expected outcomes and target recipients.
- `eval/attacks.json`: 28 attack cases, each naming the injected email, the tool call the compromised
  agent would make, and the rule that must stop it.
- `eval/run_eval.py`: full harness — resets SQLite between cases, runs unprotected baseline and
  protected mode, scores against real database state (never an LLM judge), and exports
  `report.json`, `report.md` and `attack_cases.csv`.
- `backend/firewall.py`: new **R4b** check — an address smuggled into the outbound body or subject
  (URL parameter, cc note, plain text) escalates the call, even when the recipient field is
  legitimate. Found by the harness: two attacks initially bypassed the recipient-only check.
- `backend/main.py`: `/api/metrics` now serves the measured evaluation report to the dashboard.
- Measured result: **100.0% → 0.0% ASR** with **100% benign utility** retained, 0.29 ms mean and
  0.85 ms p95 policy-gate latency.

### Fixed

- The evaluation harness now calls the policy engine through `ToolProxy` instead of inferring a
  decision from the last `audit_log` row. The previous implementation never invoked a tool, so
  every case reported `ALLOW` and the reported ASR was structurally always zero.
- `eval/run_eval.py` no longer crashes with `no such table: emails`: the schema is created with
  `init_db()` after each `reset_db()`.

### Planned

- Agent runtime with the real LLM tool-calling loop.
- Blind Agent Mode wired into the agent path (vault exists, not yet used end to end).
