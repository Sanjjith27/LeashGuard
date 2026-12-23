import { ShieldCheck } from 'lucide-react';

interface LogoProps {
  compact?: boolean;
  light?: boolean;
  iconOnly?: boolean;
  onClick?: () => void;
}

export default function Logo({ compact = false, light = false, iconOnly = false, onClick }: LogoProps) {
  const content = (
    <>
      <span
        className={`relative flex h-9 w-9 items-center justify-center rounded-xl shadow-[0_10px_22px_-12px_rgba(12,74,59,0.9)] ${
          light ? 'bg-white text-pine-solid' : 'bg-pine-solid text-white'
        }`}
      >
        <ShieldCheck className="h-5 w-5" strokeWidth={2.2} />
        <span className="absolute -right-0.5 -top-0.5 h-2.5 w-2.5 rounded-full bg-clay-400 ring-2 ring-canvas" />
      </span>
      {!iconOnly && (
        <span className="leading-none text-left">
          <span
            className={`block text-[17px] font-semibold tracking-tight ${
              light ? 'text-white' : 'text-ink'
            }`}
          >
            LeashGuard
          </span>
          {!compact && (
            <span
              className={`mt-1 block text-[10px] font-medium uppercase tracking-[0.18em] ${
                light ? 'text-pine-100/80' : 'text-ink-faint'
              }`}
            >
              Agent Firewall
            </span>
          )}
        </span>
      )}
    </>
  );

  if (onClick) {
    return (
      <button
        type="button"
        onClick={onClick}
        className="flex items-center gap-2.5"
        aria-label="LeashGuard home"
        title="Back to home"
      >
        {content}
      </button>
    );
  }
  return <div className="flex items-center gap-2.5">{content}</div>;
}
