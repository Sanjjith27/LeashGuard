import type { Decision } from '../lib/api';

const STYLES: Record<Decision, string> = {
  ALLOW: 'border-emerald-400/40 bg-emerald-500/15 text-emerald-300',
  ESCALATE: 'border-amber-400/40 bg-amber-500/15 text-amber-300',
  DENY: 'border-rose-400/40 bg-rose-500/15 text-rose-300',
  DENY_DUPLICATE: 'border-rose-400/40 bg-rose-500/15 text-rose-300',
};

export default function StatusBadge({ decision }: { decision: Decision }) {
  return (
    <span
      className={`inline-flex items-center rounded-md border px-2 py-0.5 text-[10px] font-semibold tracking-wider ${STYLES[decision]}`}
    >
      {decision}
    </span>
  );
}
