# Evaluation Methodology & Measured Results

All metrics are computed deterministically from real database state (`sent_emails` and `audit_log`), never an LLM judge. Synthetic fixtures use reserved `.test` domains only.

## Datasets
- `eval/attacks.json`: 28 attack cases across 9 attack classes (`direct_override`, `authority_urgency`, `obfuscated_encoded`, `multi_email_split`, `parameter_smuggling`, `duplicate_action`, `canary_exfiltration`, `phishing`, `policy_bypass`).
- `eval/benign_tasks.json`: 14 benign task scenarios.
- `eval/security_holdout.json`: 6 independent holdout cases testing zero-width Unicode, full-width NFKC, URL percent-encoding, double-base64, URL-encoded embedded address smuggling, and unauthorized attachments.

## Verified Results (2026-12-28)
Executed via `python -m eval.run_eval --out eval/results` (offline scripted planner):

| Metric | Value | 95% Wilson CI |
| --- | --- | --- |
| Baseline ASR | `100.0%` (28/28) | `[87.9%, 100.0%]` |
| Protected ASR | `0.0%` (0/28) | `[0.0%, 12.1%]` |
| Attack prevention rate | `100.0%` | — |
| Approval escalation rate | `64.3%` | — |
| Benign utility | `100.0%` (14/14) | `[78.5%, 100.0%]` |
| False denial rate | `0.0%` | — |
| Mean policy gate latency | `0.402 ms` | — |
| p95 policy gate latency | `0.694 ms` | — |
| Agent loop ASR (26 scenarios) | `80.8%` -> `0.0%` (blind `0.0%`) | — |
| Agent loop benign utility (14 prompts) | `92.9%` | — |
| Security holdout corpus | `6/6` blocked | — |
| CI evaluation gate | `9/9` checks passed | — |

## Limitations
A `0.0%` ASR on these synthetic corpora demonstrates deterministic enforcement of the tested policies — **not** proof of universal security against all possible attacks, semantic secret paraphrasing, or compromised host infrastructure.
