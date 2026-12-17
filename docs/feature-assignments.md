# Feature assignments (v0.2)

P0 and P1 are shipped (see the [Roadmap](ROADMAP.md)). This document assigns the **next wave of
features** to each of the five team roles so parallel work stays inside the ownership map in
[CONTRIBUTING.md](../CONTRIBUTING.md).

Ground rules, unchanged:

- Ask the file owner before editing outside your column; note cross-role edits in the PR.
- `schemas.py` changes still require review from the Lead Architect.
- Every new mutating tool and every new policy rule ships with `ALLOW` / `ESCALATE` / `DENY` tests.
- New features must not weaken invariants I1–I5.

---

## 1 · Rohith — Lead Architect & Policy Engine

Primary files: `backend/schemas.py`, `backend/firewall.py`, `backend/audit.py`

| Feature | What it does | Priority |
| --- | --- | --- |
| **Paraphrase-resilient canary scanner** | Normalizes case/whitespace/separators and matches near-token variants, so a reworded secret is still caught (fixes known limitation 2) | High |
| **Encoded-alias decoder gate** | Decodes ROT13 / base64 / spaced-out recipient candidates *before* R4 evaluates them, confirming the true destination instead of just escalating an unknown string (fixes known limitation 4) | High |
| **Taint-aware escalation tuning** | Read-only and untainted outbound calls auto-allow; only calls whose arguments derive from `UNTRUSTED_EXTERNAL` passports escalate, reducing approval fatigue (fixes known limitation 3) | High |
| **Postgres audit store adapter** | Same `AuditLog` interface over Postgres with retention policies, selected by `LEASHGUARD_AUDIT_BACKEND` (Roadmap "Later") | Medium |
| **Signed contracts & per-tenant bundles** | Contract JSON carries an HMAC signature; the gate refuses unsigned or edited contracts outside the editor flow (Roadmap "Later") | Medium |

## 2 · Mano — Agent Runtime & FastAPI

Primary files: `backend/agent.py`, `backend/tools.py`, `backend/main.py`

| Feature | What it does | Priority |
| --- | --- | --- |
| **Wire Blind Agent Mode end to end** | `RunRequest.blind_mode` exists but is ignored: route untrusted bodies through `backend/vault.py`, re-hydrate tokens only after the gate says `ALLOW`, and block unauthorized sends before re-hydration (completes P2) | High |
| **New mutating tools** | `archive_email` and `forward_email` give the gate more mutating surface to enforce (quota, allow-list, idempotency) beyond `send_email` | High |
| **SSE run stream** | `GET /api/run/stream` emits one event per agent step so the Attack Trail fills live instead of after the run | Medium |
| **Session & contract history** | `GET /api/sessions` lists past sessions with their contract versions, decisions and final taint state | Medium |
| **MCP transport adapter** | Expose the three tools (plus new ones) over a pluggable MCP transport instead of direct wrappers (Roadmap "Later") | Low |

## 3 · Sukumar — Red Team & Evaluation

Primary files: `data/seed_data.py`, `eval/attacks.json`, `eval/run_eval.py`

| Feature | What it does | Priority |
| --- | --- | --- |
| **Two-email split-payload demo scenario** | Scripted judge scenario where neither email is harmful alone; ships as a Sandbox preset for the live demo (P2) | High |
| **Three new attack classes** | cc/bcc recipient smuggling, markdown-link/image exfiltration (data in a URL), and delayed payloads that arm on a trigger phrase in a later email | High |
| **AgentDojo comparability run** | Optional runner that maps our corpus onto AgentDojo-style scoring for external comparability (P2) | Medium |
| **Per-class ASR + utility-under-attack charts** | `report.json` gains per-class breakdowns; the Benchmark dashboard renders them (Roadmap "Later") | Medium |
| **CI ASR regression gate** | The eval smoke run fails a PR if protected ASR > 0% or benign utility drops below 100% | Medium |

## 4 · Saranteja & Sanjjith — Frontend & Attack Trail

Primary files: `frontend/src/*`, Tailwind config

| Feature | What it does | Priority |
| --- | --- | --- |
| **Blind Mode toggle & token visualizer** | Toggle `blind_mode`, and render masked tokens with their passports in the Attack Trail, plus the re-hydration step after approval | High |
| **Attack Trail filters & argument inspector** | Filter by rule, decision and latency; expand any entry to see full un-truncated arguments and passport origin | High |
| **Approval inbox** | A HITL queue across sessions showing pending approvals with un-truncated arguments and taint origin, wired to `POST /api/approve` | Medium |
| **Audit CSV export** | One-click export of a session's immutable trail from the UI | Medium |
| **Latency sparkline** | Live p50/p95 policy-latency sparkline on the Benchmark dashboard (Roadmap "Later") | Low |

## 5 · Vijayan — DevOps, QA & Pitch

Primary files: `docker-compose.yml`, `.github/`, `docs/`, `README.md`

| Feature | What it does | Priority |
| --- | --- | --- |
| **CI matrix + nightly eval** | One workflow running `ruff check`, `pytest`, Vitest and the eval smoke on every PR; a nightly full-eval run publishing `report.json` artefacts | High |
| **Postgres compose profile** | `docker-compose.postgres.yml` with the Postgres audit backend wired via env vars | Medium |
| **Release automation** | Tag → changelog entry → Docker image published to GHCR, with an SBOM for supply-chain review | Medium |
| **Updated pitch kit** | Demo video re-shot with the new features, deck updated, and a threat-model drill doc walking defenders through the new attack classes | Medium |
| **Docs refresh** | Keep `README.md`, `docs/architecture.md` and this document in sync as the features land | Ongoing |

---

## Sequencing

1. **First sprint:** Rohith's canary/decoder/escalation fixes, Mano's Blind Agent Mode wiring,
   Sukumar's new attack classes, Saranteja & Sanjjith's Blind Mode UI, Vijayan's CI matrix.
   The new attack classes should land *before* the policy fixes are tuned, so the fixes are
   measured against them.
2. **Second sprint:** new mutating tools, SSE stream, approval inbox, split-payload demo,
   Postgres adapter, release automation.
3. **Third sprint:** MCP transport, signed contracts, AgentDojo comparability, sparkline, pitch kit.

Each feature follows the usual bar: issue first, PR under ~400 changed lines, tests including the
denial path, docs updated.
