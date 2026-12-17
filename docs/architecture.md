# Architecture

LeashGuard separates the **control plane** (trusted intent and policy) from the **data plane**
(untrusted content and model reasoning). No LLM sits inside the critical policy decision path.

## Component map

| Component | Module | Responsibility |
| --- | --- | --- |
| Intent Contract compiler | `backend/agent.py` | Turns the trusted prompt into a validated capability manifest |
| Agent runtime | `backend/agent.py` | Tool-calling loop at temperature 0, one model call per step |
| Tool proxy | `backend/firewall.py` | Intercepts every call and applies rules R0–R5 |
| Token vault (optional) | `backend/vault.py` | Blind Agent Mode masking with provenance binding |
| Mailbox tools | `backend/tools.py` | `read_email`, `search_emails`, `send_email` over SQLite |
| Audit store | `backend/audit.py` | Append-only `audit_log`, unique idempotency keys |
| API | `backend/main.py` | Control-plane endpoints and OpenAPI docs |
| Fixtures | `data/seed_data.py` | Synthetic mailbox, documents and canary token |
| Harness | `eval/run_eval.py` | Baseline vs. protected scoring against DB state |

## Request lifecycle

1. **Compile.** `POST /api/contract` receives the user prompt. The compiler emits an
   `IntentContract` with `allowed_tools`, `allowed_recipients`, `allow_attachments` and
   `max_outbound_sends`. The user reviews and may edit it; the edited version is what gets stored.
2. **Run.** `POST /api/run` starts the loop. Read-only calls auto-allow but mark the session tainted
   and register every extracted address/file as an `UNTRUSTED_EXTERNAL` passport.
3. **Gate.** Before any mutating call executes, the proxy computes
   `idempotency_key = sha256(session_id, tool_name, canonical_args)`, then evaluates R0 → R5.
4. **Resolve.** `ALLOW` executes and increments the outbound counter; `ESCALATE` returns a
   `PendingApproval` and pauses; `DENY` / `DENY_DUPLICATE` block and log.
5. **Audit.** Every decision writes one immutable row with arguments, taint state, triggering rule
   and latency.

## Taint lattice

Provenance labels form a two-point lattice:

```text
TRUSTED_USER  ⊑  UNTRUSTED_EXTERNAL
```

When a tool call combines values, the result inherits the join (least upper bound) of the inputs.
Reading one external email therefore flips the session register to `taint_active = True`
permanently for that session (invariant I2). The register is checked on every outbound call, so a
split-email injection cannot launder untrusted instructions into a trusted write.

## Contract formalism

```text
C = (T_allow, R_allow, F_attach, Q_max, S_canary)
```

- `T_allow` — permitted tool names (read tools are always included)
- `R_allow` — explicit recipient allow-list extracted from the trusted prompt
- `F_attach` — whether attachments are permitted at all
- `Q_max` — outbound write budget for the session
- `S_canary` — active secret-leak patterns scanned in subject, body and attachment name

## State machine

A session is `s = (C, τ, P, K, q)` — contract, taint flag, passports, seen idempotency keys and
outbound counter. The initial state is `s₀ = (C_user, False, P_user, ∅, 0)`. Only the deterministic
policy engine transitions the state, and the database mutates **iff** the decision is `ALLOW` or a
human explicitly approves an `ESCALATE`.

## Failure behaviour

- A rule evaluator that raises is treated as `DENY` (fail closed).
- A missing contract is `DENY`, never an implicit allow.
- A duplicated key returns the cached result instead of re-executing the tool.
- Audit writes happen before tool execution; an audit failure blocks the call.

## Deployment topology

```text
Browser ──HTTPS──▶ Vercel (React + Vite static build)
                        │
                        └──HTTPS──▶ FastAPI container (Render / Railway / local Docker)
                                        └── SQLite volume (synthetic data only)
```

`docker compose up --build` reproduces the whole stack locally with no external services.
