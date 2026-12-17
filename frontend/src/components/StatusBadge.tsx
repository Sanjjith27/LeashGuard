import type { Decision } from '../lib/api';

const STYLES: Record<Decision, string> = {
  ALLOW: 'bg-semantic-allow text-white',
  ESCALATE: 'bg-semantic-escalate text-white',
  DENY: 'bg-semantic-deny text-white',
  DENY_DUPLICATE: 'bg-semantic-deny text-white',
};

export default function StatusBadge({ decision }: { decision: Decision }) {
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded text-xs font-semibold tracking-wide ${STYLES[decision]}`}
    >
      {decision}
    </span>
  );
}
