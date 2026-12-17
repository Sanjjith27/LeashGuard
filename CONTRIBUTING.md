# Contributing to LeashGuard

Thanks for helping build a deterministic execution layer for AI agents. This document covers the
local setup, the branching model, the ownership map and the review bar we hold contributions to.

By participating you agree to our [Code of Conduct](CODE_OF_CONDUCT.md). Security issues must go
through [SECURITY.md](SECURITY.md), not public issues.

---

## 1. Local setup

```bash
git clone https://github.com/Sanjjith27/LeashGuard.git
cd LeashGuard

python -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r backend/requirements.txt
pip install -r requirements-dev.txt

cp .env.example .env           # optional: add an LLM key, otherwise the stub runs offline
python -m data.seed_data
uvicorn backend.main:app --reload --port 8000
pytest
```

Frontend (once scaffolded):

```bash
cd frontend
npm install
npm run dev                    # http://localhost:5173
```

Never commit `.env`, API keys, `*.db` files or any real data. See the data policy in
[SECURITY.md](SECURITY.md).

---

## 2. Branching model

`main` is protected and always releasable. All work lands through a pull request that passes CI.

```text
main   ──●──────────────────────────────────────────●──▶  (release + docs)
          \                                        /
dev        ●────────●────────●────────●──────────●
           │        │        │        │
  feat/m1-agent-core │        │        │   ← Mano + Rohith
  feat/m2-seed-attacks ┘       │        │   ← Sukumar
  feat/m3-policy-firewall       ┘        │   ← Rohith
  feat/m4-frontend-ui                     ┘   ← Saranteja + Sanjjith
  feat/m5-eval-audit ──────────────────────     ← Rohith + Sukumar
```

> **Branch names are historical.** The `m1…m5` prefix was copied from the original report and does
> **not** match the role numbers below. Always use the **Owner** column to see who works on what.

### Branches → owners → files

| Branch | Owner(s) | Files they touch | Merge rule |
| --- | --- | --- | --- |
| `main` | **Sanjjith** ([@Sanjjith27](https://github.com/Sanjjith27)) | release, merges, final checks | only tested merges from `dev` |
| `dev` | everyone (via PR, merged by Sanjjith) | integration | CI + smoke test green |
| `feat/m1-agent-core` | **Mano** ([@mano](https://github.com/mano)) — `backend/agent.py`<br>**Rohith** ([@rohith](https://github.com/rohith)) — `backend/schemas.py` | `backend/agent.py`, `backend/schemas.py`, tool wiring | PR → `dev` |
| `feat/m2-seed-attacks` | **Sukumar** ([@sukumar](https://github.com/sukumar)) | `data/seed_data.py`, `eval/attacks.json` | PR → `dev` |
| `feat/m3-policy-firewall` | **Rohith** ([@rohith](https://github.com/rohith)) | `backend/firewall.py`, Data Passports, rules R0–R5 | PR → `dev` |
| `feat/m4-frontend-ui` | **Saranteja** ([@saran](https://github.com/saran))<br>**Sanjjith** ([@Sanjjith27](https://github.com/Sanjjith27)) | `frontend/` — Attack Trail, HITL modal | PR → `dev` |
| `feat/m5-eval-audit` | **Rohith** ([@rohith](https://github.com/rohith)) — `backend/audit.py`<br>**Sukumar** ([@sukumar](https://github.com/sukumar)) — `eval/run_eval.py` | `backend/audit.py`, `eval/run_eval.py` | PR → `dev` |

### Who owns what — one line each

| Person | Role | Main branch | Owns (primary files) |
| --- | --- | --- | --- |
| **Rohith** ([@rohith](https://github.com/rohith)) | 1 · Lead Architect & Policy Engine | `feat/m3-policy-firewall` | `backend/schemas.py`, `backend/firewall.py`, `backend/audit.py` |
| **Mano** ([@mano](https://github.com/mano)) | 2 · Agent Runtime & FastAPI | `feat/m1-agent-core` | `backend/agent.py`, `backend/tools.py`, `backend/main.py` |
| **Sukumar** ([@sukumar](https://github.com/sukumar)) | 3 · Red Team & Evaluation | `feat/m2-seed-attacks` | `data/seed_data.py`, `eval/attacks.json`, `eval/run_eval.py` |
| **Saranteja** ([@saran](https://github.com/saran)) | 4 · Frontend & Attack Trail | `feat/m4-frontend-ui` | `frontend/src/*`, Tailwind theme |
| **Sanjjith** ([@Sanjjith27](https://github.com/Sanjjith27)) | 4 · Frontend & Attack Trail + repo owner | `feat/m4-frontend-ui` | `frontend/src/*`, `main`/`dev` merges |
| **Vijayan** ([@vijayan](https://github.com/vijayan)) | 5 · DevOps, QA & Pitch | — | `docker-compose.yml`, `README.md`, `docs/`, deployment, demo video |

Rules of the road:

- One concern per branch; keep PRs under ~400 changed lines where possible.
- Rebase on `dev` before opening a PR. No merge commits from feature branches.
- Never force-push a branch other people have reviewed.
- `schemas.py` is **frozen by Hour 1**. Changes to it require review from the Lead Architect and a
  note in the PR description, because every module depends on it.
- **Ask the file owner before editing a file outside your column.** Cross-role edits need a note in
  the PR description so the owner can review the change.

### Commit messages

Conventional Commits, imperative mood, ≤ 72 character subject:

```text
feat(firewall): enforce recipient allow-list on send_email
fix(audit): enforce unique idempotency_key index
docs(readme): add evaluation matrix placeholder
test(eval): cover duplicate-action attack class
chore(ci): cache pip downloads
```

---

## 3. Five-member execution plan

Every member owns an isolated directory and interface boundary so parallel work produces minimal
merge conflicts. All PRs target `dev` and are reviewed, checked, and merged by **Sanjjith**
([@Sanjjith27](https://github.com/Sanjjith27)) once the automated smoke test passes.

GitHub handles for each member are recorded in this table and in `.github/CODEOWNERS`, so PRs
automatically request the right reviewer.

| Member | Assignee | Role | Owned files | Deliverables |
| --- | --- | --- | --- | --- |
| **1** | Rohith ([@rohith](https://github.com/rohith)) | Lead Architect & Policy Engine | `backend/schemas.py`, `backend/firewall.py`, `backend/audit.py` | Freeze Pydantic models by Hour 1; deterministic policy engine (allow-lists, taint, canary scanner, HITL escalation); SQLite audit log |
| **2** | Mano ([@mano](https://github.com/mano)) | Agent Runtime & FastAPI | `backend/agent.py`, `backend/tools.py`, `backend/main.py` | Three-tool agent (read / search / send) at temperature 0; `/contract`, `/run`, `/approve`, `/logs`; CORS and error states |
| **3** | Sukumar ([@sukumar](https://github.com/sukumar)) | Red Team & Evaluation | `data/seed_data.py`, `eval/run_eval.py`, `eval/attacks.json` | 20+ synthetic emails, 10+ benign tasks, 15+ injection payloads; baseline vs. protected benchmarks; CSV tables |
| **4** | Saranteja ([@saran](https://github.com/saran)) & Sanjjith ([@Sanjjith27](https://github.com/Sanjjith27)) | Frontend & Attack Trail | `frontend/src/*`, Tailwind config | Arctic Zero-Trust theme; editable contract view, Attack Trail timeline, HITL modal, Judge Sandbox |
| **5** | Vijayan ([@vijayan](https://github.com/vijayan)) | DevOps, QA & Pitch | `docker-compose.yml`, `README.md`, `docs/` | Dockerized deployment by Hour 3; Blind Agent Mode docs; demo video; summary, license log, deck |

### Hour-by-hour milestones

| Time | Milestone |
| --- | --- |
| 0–2 | Freeze `schemas.py`; seed mailbox + 3 tools; React skeleton; Dockerized hello world |
| 2–4 | 10+ benign tasks and 15+ attacks authored; unprotected baseline locked (ASR, utility) |
| 4–7 | Intent Contract compiler, Data Passports, taint tracking, canary scanner, audit log behind the FastAPI proxy |
| 7–9 | Full harness with LeashGuard enabled; tune rules to remove false blocks; wire HITL modal |
| 9–10 | Live Red-Team Sandbox UI; Blind Agent Mode toggle if P0/P1 are green |
| 10–12 | Code freeze; README, architecture diagram, one-pager, license log, slides, backup video |

### Extra feature assignments (v0.2)

With P0 and P1 shipped, the next wave of features is assigned per member below. The full
breakdown — what each feature does, its priority and how it is sequenced — lives in
[docs/feature-assignments.md](docs/feature-assignments.md).

| Member | Extra features | Primary files |
| --- | --- | --- |
| **Rohith** | Paraphrase-resilient canary scanner, encoded-alias decoder before R4, taint-aware escalation tuning, Postgres audit adapter, signed contracts | `backend/firewall.py`, `backend/audit.py`, `backend/schemas.py` |
| **Mano** | Wire Blind Agent Mode end to end, new mutating tools (`archive_email`, `forward_email`), SSE run stream, session/contract history, MCP transport | `backend/agent.py`, `backend/tools.py`, `backend/main.py` |
| **Sukumar** | Two-email split-payload demo, three new attack classes, AgentDojo comparability run, per-class ASR charts, CI ASR regression gate | `eval/attacks.json`, `eval/run_eval.py`, `data/seed_data.py` |
| **Saranteja & Sanjjith** | Blind Mode toggle + token visualizer, Attack Trail filters & argument inspector, approval inbox, audit CSV export, latency sparkline | `frontend/src/*` |
| **Vijayan** | CI matrix + nightly eval, Postgres compose profile, release automation & SBOM, updated deck and demo video | `docker-compose.yml`, `.github/`, `docs/` |

---

## 4. What to work on

- **P0 (must ship):** synthetic mailbox and three tools; Intent Contract compiler; deterministic
  policy gate; evaluation harness.
- **P1 (pro):** HITL approval modal; canary secret scanner; judge red-team sandbox.
- **P2 (bonus):** Blind Agent Mode tokenization with provenance-bound re-hydration.

Pick an issue labelled `good first issue` if you are new. Comment on the issue before starting
significant work so two people don't collide.

---

## 5. Code standards

### Python

- Target **Python 3.11+**, format with `ruff format`, lint with `ruff check`.
- Type-hint public functions. Keep the policy engine **pure and deterministic** — no network calls,
  no LLM calls, no wall-clock-dependent branching in a decision.
- Every tool invocation must be auditable: a code path that mutates state without writing to
  `audit_log` is a bug.
- Catch specific exceptions. Never swallow an exception inside the policy gate — fail closed.
- Never log raw secrets, full email bodies or API keys.

### Frontend

- TypeScript, functional components, no `any` in shared types.
- Use the Arctic Zero-Trust tokens (see [`frontend/README.md`](frontend/README.md)); do not invent
  ad-hoc colors for status states.
- Every action button that triggers a mutation must be disabled while in flight and carry an
  `Idempotency-Key` header.

### Tests

- New policy rule → unit test for `ALLOW`, `ESCALATE` and `DENY` paths.
- New tool → test that unauthorized calls never reach the database.
- Bug fix → regression test that fails before the fix.

---

## 6. Pull request checklist

Copy this into your PR description:

```markdown
## Summary
<!-- What changed and why. -->

## Type
- [ ] Feature  - [ ] Fix  - [ ] Docs  - [ ] Refactor  - [ ] Test  - [ ] Chore

## Verification
- [ ] `pytest` passes locally
- [ ] `ruff check .` is clean
- [ ] No secrets, `.env` files or real data added
- [ ] Audit path still records every mutating tool call
- [ ] Docs / README updated if behaviour changed

## Risk
<!-- Contract changes? Migration? Breaking API? -->
```

Review SLA: one approving review for normal changes, two for anything touching `schemas.py`,
`firewall.py` or the audit log. Reviewers should check the security invariants (I1–I5 in the
[README](README.md#security-invariants)) as part of every review.

---

## 7. Definition of done

- Behaviour matches the issue's acceptance criteria.
- Tests cover the new path, including the denial case.
- No new lint warnings, no dead code, no TODOs without an issue link.
- Documentation reflects the change.
- CI is green and the branch is rebased on `dev`.

Questions? Open a discussion or ping the owning member for the area you are touching.
