# Blind Agent Mode

> **Status:** Optional P2 feature (scaffolded in [`backend/vault.py`](../backend/vault.py); `mask()` and `rehydrate()` pending Member 1 implementation).

## Overview

Blind Agent Mode prevents sensitive values in untrusted data from ever reaching the LLM in plaintext while still allowing the deterministic policy gate to enforce provenance-based rules.

## How It Works

1. **Tokenization (`TokenVault.mask`)**
   - Before untrusted text is passed to the model, sensitive values are replaced with deterministic, session-scoped placeholders such as `[EMAIL_1]`.
   - Repeated occurrences of the same value within a session map to the same token (idempotent).

2. **Provenance Binding (`TokenVault.passport_for`)**
   - Each token is bound to its `DataPassport` inside `TokenVault._passports`.
   - The model only sees the placeholder token, while the policy gate (`backend/firewall.py`) can look up the real `DataPassport` to evaluate taint and allow-list rules.

3. **Authorized Re-hydration (`TokenVault.rehydrate`)**
   - If the policy gate authorizes a tool call (e.g. `ALLOW` or approved `ESCALATE`), the token is resolved back to its real value at execution time.
   - If the policy gate denies the call (`DENY`), the real value is never exposed or transmitted.

## Security Guarantees

- **Model Blindness:** The LLM never observes raw sensitive values (e.g., emails, secrets, canary tokens) in its prompt context.
- **Deterministic Enforcement:** Policy decisions are made on the bound `DataPassport` rather than trusting model output.
- **Fail-Closed:** Unrecognized or unauthorized tokens are never re-hydrated.
