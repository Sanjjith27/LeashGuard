import { ShieldCheck, ShieldAlert } from 'lucide-react';

interface PassportChipProps {
  tainted: boolean;
  originEmailId?: string | null;
}

export default function PassportChip({ tainted, originEmailId }: PassportChipProps) {
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[10px] font-medium ${
        tainted
          ? 'border-amber-400/40 bg-amber-500/10 text-amber-300'
          : 'border-emerald-400/40 bg-emerald-500/10 text-emerald-300'
      }`}
    >
      {tainted ? <ShieldAlert className="h-3 w-3" /> : <ShieldCheck className="h-3 w-3" />}
      <span>{tainted ? 'TAINTED' : 'TRUSTED'}</span>
      {originEmailId && <span className="font-mono text-[10px] opacity-80">({originEmailId})</span>}
    </span>
  );
}
