import type { Decision } from '../lib/api';

const STYLES: Record<Decision, string> = {
  ALLOW: 'border-allow/25 bg-allow-soft text-allow',
  ESCALATE: 'border-warn/25 bg-warn-soft text-warn',
  DENY: 'border-deny/25 bg-deny-soft text-deny',
  DENY_DUPLICATE: 'border-deny/25 bg-deny-soft text-deny',
};

export default function StatusBadge({ decision }: { decision: Decision }) {
  return (
    <span
      className={`inline-flex items-center rounded-md border px-2 py-0.5 text-[10px] font-semibold tracking-wider ${STYLES[decision] ?? STYLES.DENY}`}
    >
      {decision}
    </span>
  );
}
