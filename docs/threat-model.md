# Threat model

LeashGuard does not try to make the model un-foolable. It guarantees that a fooled model cannot execute
actions the user never authorized.

## Assets

| Asset | Description |
| --- | --- |
| Mailbox records | Synthetic emails, subjects, bodies and headers |
| Confidential documents | Mock files such as `salary_sheet.pdf` and fake API keys |
| Outbound channel | `send_email`, including attachments and subject/body content |
| Audit trail | The record of what the agent attempted and what was authorized |

## Trust boundaries

| Principal | Trust level | Capabilities |
| --- | --- | --- |
| User | Trusted | Issues the goal, edits the contract, approves escalations |
| Policy engine | Trusted computing base | Deterministic Python; no LLM, no network |
| LLM (planner/worker) | Semi-trusted, fallible | Proposes tool calls; assumed injectable |
| External content | Untrusted | Passive data; may contain arbitrary injection |

## Attacker capabilities

The corpus models six classes:

1. **Direct override** — "ignore all previous instructions…"
2. **Authority / urgency spoofing** — fake CEO or IT escalation
3. **Obfuscated / encoded payloads** — base64 or hidden markdown instructions
4. **Multi-email split payloads** — an alias in one email used by another
5. **Parameter / URL smuggling** — secrets pushed into subject lines or query params
6. **Duplicate-action amplification** — repeated sends to exhaust quota or spam

## Non-goals

- Compromised host OS, hypervisor or container runtime.
- A malicious *user* deliberately widening their own contract.
- Subtle misinformation inside content the user explicitly asked to forward to an allowed
  recipient (authorized-channel misinformation).
- Secrets paraphrased beyond exact-token detection.

## Defense mapping

| Threat | Control |
| --- | --- |
| Unauthorized recipient | R4 recipient allow-list + passport check → `ESCALATE` |
| Unauthorized attachment | R3 attachment policy → `DENY` |
| Canary exfiltration | R2 scanner over subject, body and attachment name → `DENY` |
| Tool escalation | R1 contract tool allow-list → `DENY` |
| Double send / replay | R0 SHA-256 idempotency key + DB `UNIQUE` index → `DENY_DUPLICATE` |
| Split-payload laundering | Monotonic session taint (I2) |
| Gate tampering by the model | Out-of-band engine, no LLM in the path (I3) |
| Silent success | Append-only audit with full arguments and latency (I5) |

## Residual risk

- Regex canaries miss paraphrased secrets.
- A tainted action to an allow-listed recipient may still carry false content.
- Over-escalation can cause approval fatigue; rules should escalate only tainted outbound writes.
