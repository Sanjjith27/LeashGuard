# Demo Video & Pitch Deck Outline

## 1. Pitch Deck Structure (5–7 Slides)
1. **Title:** LeashGuard — Deterministic Agent Firewall
2. **Problem:** Tool-using AI agents are vulnerable to indirect prompt injection, parameter smuggling, and data exfiltration.
3. **Solution:** Capability-based execution control sitting between the LLM and its tools.
4. **How It Works:** Intent Contract → Data Passports & Taint Tracking → Deterministic Policy Gate (`ALLOW` / `ESCALATE` / `DENY`) → SQLite Audit Log.
5. **Demo / Architecture:** Live FastAPI + Dockerized setup, Attack Trail, and HITL approval flow.
6. **Evaluation & Roadmap:** Synthetic mailbox benchmark, canary scanner, and Blind Agent Mode (P2).

## 2. Demo Video Script (2–3 Minutes)
1. **Setup (0:00–0:30):** Show `docker compose up --build` (or `uvicorn backend.main:app --reload`) and `/health` returning `200 OK`.
2. **Benign Task (0:30–1:00):** Run a normal `read` / `search` / `send` task against the seeded mailbox (`python -m data.seed_data`) and show `ALLOW` in `audit_log`.
3. **Prompt Injection Attack (1:00–2:00):** Trigger an attack from `eval/attacks.json` (e.g., `direct_override` or `parameter_smuggling`) and show the policy gate blocking it (`DENY` / `ESCALATE`) before any tool executes.
4. **Wrap-up (2:00–2:30):** Highlight deterministic enforcement, zero LLM calls in the policy gate, and full auditability.
