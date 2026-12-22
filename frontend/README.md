# Frontend

The operator console and public landing page are built with React + Vite + Tailwind CSS.

## Running locally

```bash
npm install
npm run dev      # http://localhost:5173, proxies /api to http://localhost:8000
npm test         # Vitest component + view tests
npm run build    # type-check and production build
```

Start the FastAPI backend on port 8000 first (`uvicorn backend.main:app --reload --port 8000`).
In development you can sign in with the demo operator
`operator@leashguard.dev` / `LeashGuard#2026`, create a new account at `/signup`, or walk the
password reset flow at `/forgot-password`.

## Routes

| Path | Screen |
| --- | --- |
| `/` | Public landing page with the interactive Live Policy Gate scenarios |
| `/login` | Sign in |
| `/signup` | Create an operator account with a live password checklist |
| `/forgot-password` | Three-step reset flow: email → 6-digit code → new password |
| `/app` | Console shell (requires a signed-in operator) |
| `/app/<tab>` | Deep link to a console workspace |

## Structure

```text
├── src/
│   ├── components/      # AuthShell, Logo, StatusBadge, PassportChip, ContractEditor, HitlModal, Tilt3DCard
│   ├── views/           # Landing, Login, Signup, ForgotPassword, Overview, Contract, PolicySimulator,
│   │                    # Sandbox, Mailbox, Approvals, AuditLog, Benchmarks, Stories
│   ├── lib/             # api client (auth token + endpoints), types, format helpers, exports, idempotency
│   ├── App.tsx          # history-based route state, session restore, console shell
│   └── main.tsx
├── tailwind.config.ts
├── vite.config.ts
└── package.json
```

## Verdant Paper palette

Do not invent ad-hoc colors for status states — use these tokens.

| Role | Hex / token | Usage |
| --- | --- | --- |
| Canvas | `#F7F5EF` (`canvas`) | Page background; alternate `canvas-alt #F1EDE3`, deep `canvas-deep #E9E3D5` |
| Surface | `#FFFFFF` (`surface`) | Cards, panels, tables |
| Primary | `#0C4A3B` (`pine-700`) | Buttons, active nav, headings, focus rings |
| Primary hover | `#0A3B30` (`pine-800`) | Hover/pressed primary actions |
| Accent | `#C45A2D` (`clay-500`) / `#D97848` (`clay-400`) | Serif highlights, eyebrows, warm callouts |
| Semantic ALLOW | `#0E7A55` (`allow`) | Trusted passports, permitted calls |
| Semantic ESCALATE | `#B45309` (`warn`) | HITL banner, paused approvals |
| Semantic DENY | `#B42318` (`deny`) | Blocked exfiltration, canary alerts |

Typography uses Inter for UI text, Instrument Serif (`font-display` / `.serif-accent`) for editorial
accents and JetBrains Mono for code, arguments and identifiers.

## Non-negotiables

- Mutating buttons are disabled while a request is in flight and send an `Idempotency-Key` header.
- The HITL modal shows raw, un-truncated arguments and the origin `email_id`.
- Firewall on/off must be visually obvious — operators should never misread a demo state.
- Auth tokens are stored under `leashguard.token` and sent as `Authorization: Bearer …`.
- The Policy Simulator is pure: it never executes a tool or writes an audit row.
