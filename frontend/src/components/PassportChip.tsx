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
          ? 'border-warn/25 bg-warn-soft text-warn'
          : 'border-allow/25 bg-allow-soft text-allow'
      }`}
    >
      {tainted ? (
        <ShieldAlert className="h-3 w-3" aria-hidden="true" />
      ) : (
        <ShieldCheck className="h-3 w-3" aria-hidden="true" />
      )}
      <span>{tainted ? 'Tainted' : 'Trusted'}</span>
      {originEmailId && <span className="font-mono text-[10px] opacity-80">{originEmailId}</span>}
    </span>
  );
}
