# LeashGuard — Project Summary

## Problem
Tool-using AI agents are vulnerable to indirect prompt injection, parameter smuggling, and data exfiltration when processing untrusted inputs (such as emails or external documents).

## Solution
**LeashGuard** is a deterministic agent firewall that enforces capability-based execution control between an AI agent and its tools:

- **Intent Contract Compiler:** Captures the user's explicit intent and allowed tool scope before execution.
- **Data Passports & Taint Tracking:** Tags untrusted data with provenance metadata so downstream tool calls are evaluated against their origin.
- **Deterministic Policy Gate:** Enforces pure, deterministic rules (`ALLOW`, `ESCALATE`, `DENY`) including recipient allow-lists, canary secret scanning, and Human-in-the-Loop (HITL) approval.
- **Immutable Audit Log:** Records every tool decision and execution in SQLite (`audit_log`).
- **Blind Agent Mode (P2):** Tokenizes sensitive values via `TokenVault` so the model stays blind while the policy gate enforces provenance.

## Stack
- **Backend:** Python 3.11+, FastAPI, Pydantic v2, SQLite
- **Frontend:** React, TypeScript, Tailwind CSS
- **Deployment:** Docker & Docker Compose (`docker-compose.yml`)
