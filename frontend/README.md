# Frontend

The console is a React + Vite + Tailwind application. This directory is intentionally a placeholder
until Member 4 scaffolds it (see [CONTRIBUTING.md](../CONTRIBUTING.md)).

## Planned structure

```text
├── src/
│   ├── components/      # StatusBadge, PassportChip, ContractEditor, HitlModal
│   ├── views/           # ContractView, SandboxView, BenchmarksView
│   ├── lib/             # api client, idempotency-key helper, types
│   ├── App.tsx
│   └── main.tsx
├── tailwind.config.ts
├── vite.config.ts
└── package.json
```

## Arctic Zero-Trust palette

Do not invent ad-hoc colors for status states — use these tokens.

| Role | Hex | Usage |
| --- | --- | --- |
| Primary / shell | `#0F172A` | Nav bar, audit terminal, table headers |
| Brand accent | `#0E7490` | Active tab underline, contract border, CTA |
| Highlight accent | `#0891B2` | Hover states, passport outlines |
| Surface tint | `#F0F9FF` | Editable contract panels, callouts |
| Semantic ALLOW | `#047857` | Trusted passports, permitted calls |
| Semantic ESCALATE | `#B45309` | HITL banner, tainted-but-plausible actions |
| Semantic DENY | `#B91C1C` | Blocked exfiltration, canary alerts |

## Non-negotiables

- Mutating buttons are disabled while a request is in flight and send an `Idempotency-Key` header.
- The HITL modal shows raw, un-truncated arguments and the origin `email_id`.
- Firewall on/off must be visually obvious — judges should never misread a demo state.

## Local development

```bash
npm install
npm run dev     # http://localhost:5173, proxies /api to http://localhost:8000
```
