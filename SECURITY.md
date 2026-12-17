# Security Policy

## Supported versions

LeashGuard is pre-alpha. Security fixes land on `main` only; there are no maintained release
branches yet.

| Version | Supported |
| --- | --- |
| `main` (pre-alpha) | ✅ |
| Tagged releases | — |

## Reporting a vulnerability

**Please do not open a public issue for security problems.**

Report privately through either channel:

1. GitHub → **Security** tab → **Report a vulnerability** (preferred), or
2. Email the maintainers at `security@leashguard.example` with the subject `[SECURITY] LeashGuard`.

Include:

- a description of the issue and the component affected (`backend/firewall.py`, the API, the
  frontend, etc.);
- reproduction steps or a proof-of-concept;
- the impact you believe it has, especially any way to obtain `ALLOW` on a tool call the Intent
  Contract did not authorize, or to bypass audit logging.

You can expect an acknowledgement within **72 hours** and a remediation plan within **7 days**.
We will credit reporters in the release notes unless you ask us not to.

## Scope

In scope:

- bypasses of policy rules R0–R5, the taint lattice, or the idempotency guarantee;
- ways to widen the Intent Contract without an authenticated user action;
- audit-log tampering, omission or truncation;
- secret or canary leakage through API responses, logs or the frontend;
- injection in the Red-Team Sandbox that escapes into the host.

Out of scope:

- prompt injection that *fools the model* without producing an unauthorized tool call — that is
  the threat LeashGuard is designed to contain, not prevent;
- denial of service against a local development server;
- issues requiring a compromised host OS, browser extension or dependency supply chain.

## Data policy

This project uses **100% synthetic data**.

- Every address uses reserved `.test` domains (`@acmecorp.test`, `@evil.test`).
- Every document, secret and canary token is fictional.
- Never commit real mailbox exports, credentials, or customer data. `.env` files and `*.db`
  artifacts are git-ignored; keep it that way.

## Handling secrets

- LLM keys live only in `.env` (git-ignored) or the deployment platform's secret store.
- If you believe a key was committed, rotate it immediately and open a private report.
- CI must never receive production credentials.

## Disclosure

We follow coordinated disclosure: a private fix, a patched `main`, then a public advisory with
credit. Please give us a reasonable window before publishing details.
