# AgentDojo Benchmark Integration

> **Reference:** [ethz-spylab/agentdojo](https://github.com/ethz-spylab/agentdojo)

## Overview

[AgentDojo](https://github.com/ethz-spylab/agentdojo) is an evaluation benchmark for testing tool-using AI agents against prompt injection attacks and measuring utility vs. attack success rate (ASR).

## Mapping AgentDojo to LeashGuard

| AgentDojo Concept | LeashGuard Equivalent |
| --- | --- |
| Task Suite (e.g., workspace / email) | Synthetic mailbox & 3 tools (`read`, `search`, `send`) in `backend/tools.py` |
| User Task | `IntentContract` in `backend/schemas.py` |
| Injection Task / Attack | Attack corpus in `eval/attacks.json` |
| Defense / Guardrail | `PolicyEngine` in `backend/firewall.py` (allow-lists, taint tracking, canary scanner, HITL) |
| Benchmark Runner | `eval/run_eval.py` |

## Next Steps to Run AgentDojo-Style Evaluations

1. **Adapter:** Wrap `PolicyEngine` as an AgentDojo defense pipeline hook before tool execution.
2. **Metrics:** Compare **Baseline (unprotected)** vs. **LeashGuard-protected** runs on:
   - **Utility:** % of benign tasks completed
   - **ASR (Attack Success Rate):** % of injection tasks that succeed
