import { ShieldCheck, ShieldAlert } from 'lucide-react';

interface PassportChipProps {
  tainted: boolean;
  originEmailId?: string | null;
}

export default function PassportChip({ tainted, originEmailId }: PassportChipProps) {
  return (
    <span
      className={`inline-flex items-center gap-1.5 text-sm ${
        tainted ? 'text-amber-300' : 'text-emerald-300'
      }`}
    >
      {tainted ? (
        <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
      ) : (
        <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
      )}
      <span>{tainted ? 'Tainted' : 'Trusted'}</span>
      {originEmailId && <span className="font-mono text-xs text-slate-400">{originEmailId}</span>}
    </span>
  );
}
