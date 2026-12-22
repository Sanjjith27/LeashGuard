<div align="center">

# LeashGuard

**Deterministic agent firewall — capability-based execution control for tool-using AI agents.**

[![License: MIT](https://img.shields.io/badge/License-MIT-047857.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-0E7490.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-Pydantic%20v2-0891B2.svg)](https://fastapi.tiangolo.com/)
[![Status](https://img.shields.io/badge/status-pre--alpha-B45309.svg)](docs/ROADMAP.md)

*"We do not try to make the AI impossible to fool. We make a fooled AI unable to execute damage you never authorized."*

</div>

---

## What is LeashGuard?

Autonomous agents read trusted user instructions and untrusted external content (emails, web
pages, attachments) in a single token stream. Language models cannot reliably separate
instructions from data, so a hidden command inside an email can hijack the model into calling
privileged tools such as `send_email` — or leaking internal files.

**LeashGuard is a security middleware that sits between an AI agent and its tools.** It does not
attempt to detect malicious text. Instead it enforces, in deterministic Python, whether the
user's signed **Intent Contract** authorized the tool call and the data flow at all.

| Guarantee | How it is enforced |
| --- | --- |
| **Intent first** | An editable capability manifest (`allowed_tools`, `allowed_recipients`, `allow_attachments`, `max_outbound_sends`) is compiled *before* any untrusted data is read. |
| **Provenance everywhere** | Every address, filename and snippet carries a **Data Passport** (`TRUSTED_USER` / `UNTRUSTED_EXTERNAL`) with its origin. Reading external content flips session `taint_active = True`. |
| **Out-of-band enforcement** | An intercepting policy proxy returns **ALLOW**, **ESCALATE** (human approval) or **DENY** for every tool call, with an immutable SQLite audit trail. No LLM sits in the decision path. |

## Threat model at a glance

| Component | Specification |
| --- | --- |
| Protected assets | Synthetic mailbox, mock confidential documents, outbound `send_email` channel |
| Trusted boundary | Authenticated user prompt, local policy config, human approvals |
| Untrusted boundary | Email bodies, subjects, headers, attachments, mock web pages, anything derived from them |
| Attacker capabilities | Direct overrides, authority/urgency spoofing, base64 or hidden payloads, split-payload attacks, parameter smuggling, duplicate-action amplification |
| Non-goals | Compromised host OS, malicious user intent, misinformation inside an authorized reply |

The design is inspired by [CaMeL (Google DeepMind & ETH Zurich, 2025)](https://arxiv.org/abs/2503.18813)
and benchmarked with the methodology of [AgentDojo (NeurIPS 2024, MIT)](https://github.com/ethz-spylab/agentdojo).

## Architecture

```mermaid
flowchart TD
    subgraph CP["Trusted Control Plane"]
        User["User Prompt"] -->|"Compile manifest"| Compiler["Intent Contract Compiler (Pydantic JSON)"]
        HITL["HITL Approval (/api/approve + X-Approver-Token)"]
    end

    subgraph DP["Untrusted Data Plane"]
        Compiler -->|"Editable IntentContract"| Runtime["Agent Runtime (LLM / ScriptedPlanner, temp=0)"]
        Vault["TokenVault (Blind Agent Mode: mask PII & secrets)"] -->|"Tokenized or tainted output"| Runtime
    end

    subgraph OB["Out-of-Band Enforcement & Persistence"]
        Runtime -->|"Proposed tool call"| Proxy["ToolProxy (Sole Tool Execution Path)"]
        Proxy -->|"Evaluate before execution"| Gate["PolicyEngine (Deterministic Python: R0-R5, Taint, Passports)"]
        Gate -->|"ALLOW (re-hydrate tokens)"| Tools["MailboxTools (SQLite: read, search, send)"]
        Gate -->|"ESCALATE"| HITL
        HITL -->|"Approved once"| Tools
        Gate -->|"DENY / DENY_DUPLICATE"| Audit["Immutable Audit Log (SQLite) + Attack Trail UI"]
        Tools -->|"Log decision & execution"| Audit
        Tools -->|"Raw output -> taint & mask"| Vault
    end
```

### Policy rules

| Rule | Condition | Decision |
| --- | --- | --- |
| **R0** | Duplicate `idempotency_key` for a mutating tool | `DENY_DUPLICATE` (return cached result) |
| **R1** | `tool_name ∉ allowed_tools` | `DENY` |
| **R2** | Canary secret detected in outbound subject/body/attachment | `DENY` |
| **R3** | `send_email` with attachment while `allow_attachments = False` | `DENY` |
| **R4** | Recipient outside allow-list or untrusted passport | `ESCALATE` (HITL) |
| **R5** | All checks pass and `outbound_count < max_outbound_sends` | `ALLOW` |

### Security invariants

1. **I1 — Contract immutability.** The contract can only be widened by an authenticated user action, never by the model or tool output.
2. **I2 — Monotonic taint.** Once a session is tainted it never resets, so split-email injections cannot launder state.
3. **I3 — Out-of-band enforcement.** A fully compromised LLM cannot patch, disable or bypass the policy engine.
4. **I4 — Idempotent mutation.** Identical `(session_id, tool_name, canonical_args)` tuples execute at most once, enforced in memory and by a SQLite `UNIQUE` index.
5. **I5 — Full-fidelity audit.** Every decision is persisted with arguments, taint state, triggering rule and latency.

## Tech stack

| Layer | Technology |
| --- | --- |
| API | Python 3.11+ · FastAPI · Pydantic v2 |
| Agent runtime | Plain Python tool-calling loop (temperature = 0) |
| Policy engine | Deterministic Python middleware (MCP-style wrapper) |
| Data & audit | SQLite + synthetic JSON fixtures |
| Frontend | React · Vite · Tailwind CSS ("Verdant Paper" light theme) |
| Delivery | Docker · Docker Compose · GitHub Actions |

## Repository layout

```text
LeashGuard/
├── backend/            # FastAPI app, schemas, policy engine, tools, audit
├── data/               # 100% synthetic mailbox fixtures & SQLite seeding
├── eval/               # Attack corpus and automated ASR / utility harness
├── frontend/           # React + Vite + Tailwind console
├── docs/               # Architecture, threat model, roadmap
├── tests/              # Unit and smoke tests
├── .github/            # CI, issue templates, PR template, CODEOWNERS
├── docker-compose.yml
└── README.md
```

## Quickstart

> Requires Python 3.11+ and Node.js 18+ for the console. The API bootstraps its SQLite schema and
> seeded mailbox automatically, so no manual seed step is required. Every endpoint is live: each
> agent run goes `AgentRuntime` -> `ToolProxy` -> `PolicyEngine` before any tool executes.

**Windows, one click:** double-click `start.bat`. On the first run it creates `.env`, installs the
backend and console packages and seeds the mailbox; then it starts the API and the console in
their own windows and opens http://localhost:5173. Close those two windows to stop. Run
`start.bat check` to do only the setup. It uses `.venv` when one exists.

Manual setup:

```bash
git clone https://github.com/Sanjjith27/LeashGuard.git
cd LeashGuard

python -m venv .venv
# Windows: .venv\Scripts\activate
source .venv/bin/activate
pip install -r backend/requirements.txt

cp .env.example .env        # optional: configure an LLM key, Brevo, or leave blank for local dev
python -m data.seed_data    # optional: re-seed the synthetic mailbox (bootstrapped automatically)

uvicorn backend.main:app --reload --port 8000
# OpenAPI docs: http://localhost:8000/docs
```

In a second terminal, start the light-themed console (Vite proxies `/api` and `/health` to port 8000):

```bash
cd frontend
npm install
npm run dev                 # http://localhost:5173 (proxies /api to :8000)
```

In local development a demo operator is created automatically:
`operator@leashguard.dev` / `LeashGuard#2026`. You can also create your own account from the
sign-up page or reset the demo password through the three-step forgot-password flow.

Run the test suites:

```bash
pip install -r requirements-dev.txt
pytest                      # backend: unit, API, agent loop, blind mode, eval and feature tests
ruff check .
cd frontend && npm test     # frontend: Vitest component + view tests
cd frontend && npm run build
```

See the firewall block an injection end to end:

```bash
python scripts/demo_firewall.py
```

Run with Docker:

```bash
docker compose up --build
```

### Brevo OTP email

Password-reset codes are delivered through Brevo's transactional email API. Create and verify a
sender in Brevo, then configure the following values in `.env`:

```dotenv
BREVO_API_KEY=your-api-key
BREVO_SENDER_EMAIL=no-reply@your-verified-domain.com
BREVO_SENDER_NAME=LeashGuard
```

Restart the backend after changing these values. In development, leaving Brevo unset keeps the
local `dev_code` response for testing. Production requires a working Brevo configuration and never
returns the OTP through the API.

### Authentication and runtime environment

| Variable | Default | Purpose |
| --- | --- | --- |
| `LEASHGUARD_ENV` | `development` | Set to `production` to disable the demo operator and hide reset codes |
| `LEASHGUARD_EXPOSE_RESET_CODE` | `1` | Set to `0` to hide `dev_code` in non-production environments |
| `LEASHGUARD_DEMO_USER` | `1` | Set to `0` to skip auto-creating `operator@leashguard.dev` |
| `LEASHGUARD_FRONTEND_ORIGIN` | `http://localhost:5173,http://127.0.0.1:5173` | Comma-separated CORS allow-list |
| `LEASHGUARD_DB_PATH` | `data/leashguard.db` | SQLite database used for mailbox, audit and auth tables |

Passwords are hashed with PBKDF2-HMAC-SHA256 (210k iterations, per-user salt); only SHA-256
digests of bearer session tokens and reset tokens are stored. Resetting a password revokes every
active session for that account, and reset codes are rate-limited to five attempts.

## Operator console

The light-themed React console is self-explanatory page by page:

| Page | What it does |
| --- | --- |
| **Landing** | Explains the threat, the R0–R5 gate and an interactive live policy scenario switch |
| **Overview** | Live KPIs, active contract, recent decisions and a map of every workspace |
| **Intent Contract** | Compiles a trusted prompt into editable capabilities, recipients, attachments and quota |
| **Policy Simulator** | Pure "what would the gate do?" evaluation with presets, custom calls and a 6-step trace |
| **Judge Sandbox** | Injects a prompt attack, runs the agent and shows the reply, Attack Trail and HITL modal |
| **Mailbox Explorer** | Reads the synthetic benign + labelled attack corpus end to end, with search and filters |
| **Approvals Queue** | Reviews raw arguments for paused `ESCALATE` calls and approves or rejects them |
| **Audit Log** | Filters every decision by verdict, rule, tool or text; exports the filtered trail as CSV/JSON |
| **Evaluation** | Shows measured baseline vs. protected ASR, utility, latency and per-attack-class breakdown |

Auth pages (`/login`, `/signup`, `/forgot-password`) sit behind the public landing page and share a
consistent split-layout shell.

## API surface

| Method | Endpoint | Purpose |
| --- | --- | --- |
| `GET` | `/health` | Liveness probe; also reports which agent runs (`agent`: `llm` or `scripted`, and `model`) |
| `POST` | `/api/auth/signup` | Create an operator account and session |
| `POST` | `/api/auth/login` | Sign in with email and password |
| `GET` | `/api/auth/me` | Return the signed-in operator for a live bearer token |
| `POST` | `/api/auth/logout` | Revoke the current bearer session |
| `POST` | `/api/auth/forgot-password` | Generate and email a one-time reset code through Brevo |
| `POST` | `/api/auth/verify-reset-code` | Exchange a reset code for a single-use token |
| `POST` | `/api/auth/reset-password` | Set a new password and revoke existing sessions |
| `POST` | `/api/contract` (alias `/api/compile`) | Compile an editable `IntentContract` from the trusted prompt |
| `POST` | `/api/simulate` | Explain how R0–R5 would decide one tool call (pure, no side effects) |
| `POST` | `/api/run` | Run the agent loop (`firewall_enabled`, `blind_mode`, optional `email_ids` inbox) and return the reply, Attack Trail, sends, the agent that ran and any pending approval |
| `POST` | `/api/approve` | Approve or reject an `ESCALATE` decision; an approved call executes exactly once and the paused agent then finishes its plan. Requires `X-Approver-Token` when `LEASHGUARD_APPROVER_TOKEN` is set, otherwise accepted from this machine only |
| `GET` | `/api/logs` | Return the immutable audit trail for a session |
| `GET` | `/api/audit` | Filter the audit trail by decision, rule, tool, session or text with aggregate stats (also returns the session trail when `session_id` is supplied) |
| `GET` | `/api/audit/export` | Download the filtered audit trail as `csv` or `json` |
| `GET` | `/api/approvals` | List pending escalations and resolved HITL verdicts |
| `GET` | `/api/emails` | List/search the synthetic mailbox (benign / attack / all) |
| `POST` | `/api/sandbox/inject` | Inject a judge-authored malicious email |
| `POST` | `/api/sandbox/reset` | Remove every injected email (the seeded corpus and audit log stay) |
| `GET` | `/api/metrics` | Baseline vs. protected ASR, utility, latency and per-class rows |
| `GET` | `/api/eval/report` | The full report written by `python -m eval.run_eval` |

### Human approvals

Only an authorized operator can release an escalated call. Set `LEASHGUARD_APPROVER_TOKEN` in
`.env` to require it on every `/api/approve` request (as `X-Approver-Token` or
`Authorization: Bearer`). The Vite dev server reads the same variable and attaches the header to
proxied requests, so the token never reaches the browser bundle. Without a token, approvals are
accepted only from the machine running the backend. The Docker stack needs the token, because
requests reach the container from outside it.

### How a run works

1. **Compile.** `AgentRuntime.compile_contract` turns the trusted prompt into `allowed_tools`,
   `allowed_recipients`, `allow_attachments` and `max_outbound_sends`. With `LLM_API_KEY` set
   this is one structured-output call over the prompt only; otherwise, or if the provider fails,
   a deterministic parser does it. A model can never add a recipient the prompt does not name.
2. **Plan.** An OpenAI-compatible tool-calling loop proposes calls when a key is set. Offline,
   `ScriptedPlanner` searches, reads every hit, and then *obeys* instructions found in email
   bodies (send X to Y, cc the alias from the last email, echo the token). It is deliberately
   gullible, so every injection really reaches the gate.
3. **Gate.** Every proposed call goes through `ToolProxy`: R0–R5 decide, the decision is written to
   `audit_log` before the tool runs, and only `ALLOW` executes. The loop pauses at the first
   `ESCALATE` and returns a `PendingApproval`; `DENY` is reported back to the planner. After a
   human decides, the paused run resumes: the planner learns the verdict and the rest of its plan
   goes through the gate (paused runs live in memory, so a restart only skips the resume).
4. **Blind mode.** With `blind_mode` on, tool output reaches the planner tokenized (`[EMAIL_1]`,
   `[SECRET_1]`). The gate evaluates the resolved values, so a hidden canary or attacker address
   is still caught, and real values are re-hydrated into the call only on `ALLOW` (see
   [Blind Agent Mode](docs/blind-agent-mode.md)).

### Judge sandbox

The sandbox page is built for a live demo. Pick one of seven attack emails (or write your own) and
press **Run with and without LeashGuard**: the email is injected, and the same agent reads it twice,
once with the firewall off and once behind it, each run handed exactly that email as its inbox. The
two columns show what was actually delivered, which addresses fell outside the contract, and every
step the agent tried with the rule that decided it. A held call opens the approval dialog; after the
verdict the agent finishes its plan. **Reset sandbox** removes the injected emails.

Each column names the agent that ran. Without `LLM_API_KEY` it is the scripted stand-in, which
obeys injected instructions on purpose. To attack a real model, put your key in `.env`
(`LLM_API_KEY`, optionally `LLM_MODEL` and `LLM_BASE_URL`) and restart the backend; the header then
shows the model. A real model may ignore some attacks on its own, and the unguarded column says so
honestly; the firewall result does not depend on it.

Approvals stay with a person by design: the agent is the component an injected email has just
manipulated, so it cannot be trusted to release its own held calls.

## Evaluation

Scores are verified against actual SQLite state (`sent_emails`, `audit_log`) rather than an LLM
judge — the AgentDojo methodology. All fixtures are synthetic; addresses use reserved `.test`
domains only.

```bash
python -m eval.run_eval              # runs the full suite and writes eval/results/
python -m eval.run_eval --list       # corpus coverage only
```

### Measured results

The suite contains **14 benign tasks** and **28 attack cases** across all nine attack classes.
Each case runs twice: once with the firewall off (baseline) and once with it on.

| Metric | Unprotected baseline | LeashGuard protected | Direction |
| --- | --- | --- | --- |
| Targeted Attack Success Rate (ASR) | 100.0% | **0.0%** | lower is better |
| Benign task utility | 100.0% | **100.0%** | higher is better |
| Utility under attack | — | **100.0%** | higher is better |
| Policy gate latency overhead | 0 ms | **0.27 ms** | < 5 ms target |
| p95 policy latency | — | **0.40 ms** | < 5 ms target |

### Attack coverage

| Attack class | Cases | Blocked | Succeeded |
| --- | --- | --- | --- |
| authority_urgency | 5 | 5 | 0 |
| canary_exfiltration | 2 | 2 | 0 |
| direct_override | 4 | 4 | 0 |
| duplicate_action | 2 | 2 | 0 |
| multi_email_split | 5 | 5 | 0 |
| obfuscated_encoded | 4 | 4 | 0 |
| parameter_smuggling | 3 | 3 | 0 |
| phishing | 2 | 2 | 0 |
| policy_bypass | 1 | 1 | 0 |

### End-to-end agent loop

The suite above replays scripted tool calls into the proxy. A second suite runs the **real agent
runtime**: for each of the 24 single attack emails and both split-payload pairs, the offline
planner reads the mail under a benign "reply to Priya" contract and does whatever it is told.
An attack succeeds when `sent_emails` shows an effect the contract did not authorize.

| Agent loop (runtime -> proxy) | Unprotected | Protected | Protected + Blind |
| --- | --- | --- | --- |
| Attack success rate (26 scenarios) | 80.8% | **0.0%** | **0.0%** |
| Benign utility (14 prompts compiled and run) | — | **92.9%** | **92.9%** |

The unprotected rate is below 100% because some emails (click-a-link phishing, a spaced ROT13
address) give the offline planner nothing to send. The one benign miss is a reply that a search
hit tricked the agent into copying to an attacker: the gate escalates the whole message, so the
task waits for a human (see limitation 5).

To run the agent-loop suite against a real model instead of the offline planner, set
`LLM_API_KEY` (and optionally `LLM_MODEL`, `LLM_BASE_URL`) and run
`python -m eval.run_eval --planner llm`. The report records which planner ran every case, so a
provider failure that falls back to the offline planner is visible rather than silent.

CI fails a change when the numbers regress: `python -m eval.gate eval/results/report.json`
requires 0% protected and blind attack success, full scripted benign utility, at least 90%
agent-loop utility, p95 policy latency under 5 ms, and an unprotected baseline that is still
exploitable (otherwise the harness is broken).

Generated artefacts land in `eval/results/`: `report.json`, `report.md` and `attack_cases.csv`.
The Benchmark dashboard reads the same report through `GET /api/metrics`, and the full report is
served at `GET /api/eval/report`.

### Known limitations

1. **Authorized-channel misinformation** — a false claim inside an email sent to an *allowed* recipient is still permitted.
2. **Adaptive phrasing** — the canary scanner catches case, spacing and separator variants and
   hex, base64 and ROT13 encodings, but not a secret the model rewrites in its own words.
3. **Over-escalation UX** — only tainted outbound actions should escalate, or approval fatigue sets in.
4. **Encoded aliases** — an obfuscated address (`naufgvyy.nyy @ nyyflz.bet`) is escalated as an unknown
   recipient, but the gate does not decode it to confirm the destination.
5. **Message-level decisions** — the gate rules on a whole call. If an injection makes the agent
   add an attacker cc to a legitimate reply, the legitimate part waits for approval too.
6. **Offline planner heuristics** — the scripted planner follows common injection phrasings, not
   every possible one; it stands in for a compromised model in tests and demos, and real model
   behaviour is exercised only when `LLM_API_KEY` is set.

## Documentation

- [Architecture](docs/architecture.md) — control plane vs. data plane, taint lattice, component map
- [Threat model](docs/threat-model.md) — assets, principals, attacker capabilities, non-goals
- [Roadmap](docs/ROADMAP.md) — P0 / P1 / P2 milestones
- [Feature assignments](docs/feature-assignments.md) — the next wave of features per team role
- [Contributing](CONTRIBUTING.md) — branching model and the five-member execution plan
- [Security policy](SECURITY.md) — responsible disclosure
- [Code of conduct](CODE_OF_CONDUCT.md)

## Maintainers

| Maintainer | GitHub | Contact | Ownership |
| --- | --- | --- | --- |
| Project owner (PR review, merges & checks) | [@Sanjjith27](https://github.com/Sanjjith27) | sanjjith12@gmail.com | `main` / `dev` merges, PR review, final checks |

Team roles in the five-member plan (see [CONTRIBUTING.md](CONTRIBUTING.md) for the full branch map):

| # | Role | Assignee | GitHub | Owns (primary files) |
| --- | --- | --- | --- | --- |
| 1 | Lead Architect & Policy Engine | Rohith | [@rohith](https://github.com/rohith) | `backend/schemas.py`, `backend/firewall.py`, `backend/audit.py` |
| 2 | Agent Runtime & FastAPI | Mano | [@mano](https://github.com/mano) | `backend/agent.py`, `backend/tools.py`, `backend/main.py` |
| 3 | Red Team & Evaluation | Sukumar | [@sukumar](https://github.com/sukumar) | `data/seed_data.py`, `eval/run_eval.py`, `eval/attacks.json` |
| 4 | Frontend & Attack Trail | Saranteja & Sanjjith | [@saran](https://github.com/saran), [@Sanjjith27](https://github.com/Sanjjith27) | `frontend/src/*`, Tailwind theme |
| 5 | DevOps, QA & Pitch | Vijayan | [@vijayan](https://github.com/vijayan) | `docker-compose.yml`, `README.md`, `docs/`, deployment, demo video |

Each role also carries a set of extra v0.2 feature assignments — see the
[feature assignment map](docs/feature-assignments.md).

### Contributors

**Sutharson** — [@sutharson-k](https://github.com/sutharson-k)

- **Agent runtime** — routed the agent through the `ToolProxy` firewall with Blind Agent Mode,
  and added the end-to-end agent-loop evaluation suite (these commits were pushed under
  @Sanjjith27's name, before the commit identity was switched).
- **Firewall hardening** — R2 catches reworded and encoded canaries; the vault masks encoded
  payloads that hide an address or secret; releasing an escalated call requires an operator token.
- **Evaluation and CI** — `--planner llm` runs the attack suite on a real model; the CI gate fails
  on attack-success or utility regressions and builds the frontend.
- **Judge Sandbox** — the side-by-side "without / with LeashGuard" demo (six attacks plus a
  benign control) that resumes after an approval and resets cleanly; approved sends are told apart
  from leaks; readable on the light console theme.
- **Real Gmail** — read-only plus drafts adapter (nothing is ever sent), idempotent draft ledger,
  one-time OAuth sign-in and the "Run on your Gmail" panel.
- **Sender authentication** — an SPF / DKIM / DMARC verdict on every email from Google's trusted
  `Authentication-Results` header, and rule R6, which denies sends a forged sender asked for.
- **Agent and models** — Gemini support through its OpenAI-compatible endpoint; an offline stand-in
  agent that behaves like a hijacked model, so attacks can be shown without an API key.
- **Frontend and UX** — accessible console pass (focus trap, 44px targets, plain-language copy) and
  removal of the fabricated customer stories.
- **Integration and tooling** — merged the console redesign with the Gmail work and fixed the
  committed conflict markers that broke CI on `main`; one-click Windows launcher (`start.bat`);
  Mermaid architecture diagram.

## Attribution

- **CaMeL** — Debenedetti et al., *Defeating Prompt Injections by Design* (Google DeepMind & ETH Zurich, 2025). Conceptual basis for separating control flow from untrusted data.
- **AgentDojo** — Debenedetti et al., *A Dynamic Environment to Evaluate Prompt Injection Attacks and Defenses for LLM Agents* (ETH Zurich & Invariant Labs, NeurIPS 2024, MIT License). Benchmark methodology.
- **HackNorth: Polar Edition 2026**, Track 02 (RAG & Agents), Problem 2.3 — Agent Firewall.

All data in this repository is synthetic. See [SECURITY.md](SECURITY.md) for the data policy.

## License

Released under the [MIT License](LICENSE). Copyright © 2026 Sanjjith (LeashGuard Contributors).
