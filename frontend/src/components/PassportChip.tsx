import { ShieldCheck, ShieldAlert } from 'lucide-react';

interface PassportChipProps {
  tainted: boolean;
  originEmailId?: string | null;
}

export default function PassportChip({ tainted, originEmailId }: PassportChipProps) {
  return (
    <span
      className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-medium border ${
        tainted
          ? 'bg-amber-50 text-semantic-escalate border-semantic-escalate/40'
          : 'bg-emerald-50 text-semantic-allow border-semantic-allow/40'
      }`}
    >
      {tainted ? <ShieldAlert className="w-3.5 h-3.5" /> : <ShieldCheck className="w-3.5 h-3.5" />}
      <span>{tainted ? 'TAINTED' : 'TRUSTED'}</span>
      {originEmailId && (
        <span className="font-mono text-[11px] opacity-80">({originEmailId})</span>
      )}
    </span>
  );
}
