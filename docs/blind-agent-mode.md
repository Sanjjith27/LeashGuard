# Blind Agent Mode

> **Status:** Implemented (P2). Enable per run with `blind_mode: true` on `POST /api/run`, or the
> **Blind mode** toggle in the Judge Sandbox. Code: [`backend/vault.py`](../backend/vault.py),
> [`backend/proxy.py`](../backend/proxy.py) (`ToolProxy.call(..., blind_mode=True)`).

## Overview

Blind Agent Mode keeps sensitive values in untrusted data from ever reaching the planner in
plaintext, while the deterministic policy gate still enforces every provenance rule on the real
values.

## Lifecycle of a call

1. **Tokenize tool output.** When a session runs in blind mode it gets a session-scoped
   `TokenVault`. Every `read_email` / `search_emails` result is masked before it is returned:
   email addresses become `[EMAIL_n]`, secret-shaped strings (canaries, API keys) become
   `[SECRET_n]`. The same value always gets the same token in a session, and each token is bound
   to a `DataPassport` (`UNTRUSTED_EXTERNAL`, origin `email_id`). Provenance passports on the real
   values are still registered in the session state, exactly as in normal mode.
2. **The agent proposes a call with tokens**, for example
   `send_email(to="[EMAIL_3]", body="code: [SECRET_1]")`.
3. **Unknown tokens are denied.** A placeholder the vault never issued cannot be re-hydrated, so
   the call is denied with rule `BLIND_TOKEN` before evaluation. A placeholder is never sent as a
   literal.
4. **The gate evaluates the resolved view.** Tokens are resolved in memory and R0–R5 run on the
   real values. This matters: if the gate looked only at tokens, `[SECRET_1]` would slip past the
   canary scanner (R2) and `[EMAIL_3]` past the recipient allow-list (R4).
5. **Re-hydration only on `ALLOW`.** Only an authorized call gets an executable payload with real
   values (`rehydrated: true` in the trail). `DENY` and `ESCALATE` never produce one. An escalated
   call is re-hydrated only if a human approves it through `POST /api/approve`, which executes it
   exactly once.

Each trail entry from a blind run carries `proposed_arguments` (the tokenized call as the agent
wrote it), `blind_tokens` (token passports, never values) and `rehydrated`. The audit log stores the
resolved arguments, because a human reviewer has to see the true destination to decide.

## Security guarantees

- **Planner blindness:** the planner never sees raw addresses, canaries or secret-shaped values
  from email content.
- **No decision on tokens:** policy decisions use the real values and their passports, so
  blindness cannot weaken R2 or R4.
- **Fail closed:** unknown tokens are denied; re-hydration preserves the original spelling
  byte-for-byte, so a canary that comes back is still caught by its exact match.

## Known limitations

- Encoded payloads (base64, hex) are decoded by the planner *after* masking, so the planner can
  see an address hidden inside them. The gate still evaluates the real call, so this exposes the
  value to the planner but does not let the send through.
- The user's own prompt is trusted and is not masked.

## Verified by

- `tests/test_vault.py`: tokenization, case-preserving re-hydration, resolution, unknown tokens.
- `tests/test_proxy.py`: tokenized output, unauthorized send blocked before re-hydration, canary
  behind a token denied, unknown token denied, allowed send re-hydrated, two-email split payload.
- `tests/test_agent.py` and the agent-loop suite in `eval/run_eval.py`: 0% attack success with
  blind mode on, across 26 end-to-end scenarios.
