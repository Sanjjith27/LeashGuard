import type { ReactNode } from 'react';
import { ArrowLeft, CheckCircle2, ShieldCheck } from 'lucide-react';
import Logo from './Logo';
import ThemeToggle from './ThemeToggle';

interface AuthShellProps {
  kicker: string;
  title: ReactNode;
  subtitle: string;
  points: string[];
  children: ReactNode;
  onHome: () => void;
}

export default function AuthShell({ kicker, title, subtitle, points, children, onHome }: AuthShellProps) {
  return (
    <div className="relative min-h-screen overflow-hidden bg-canvas">
      <div
        aria-hidden="true"
        className="bg-paper-grid pointer-events-none absolute inset-x-0 top-0 h-[420px] opacity-70 [mask-image:linear-gradient(to_bottom,black,transparent)]"
      />
      <div
        aria-hidden="true"
        className="pointer-events-none absolute -top-32 left-1/2 h-96 w-[42rem] -translate-x-1/2 rounded-full bg-pine-200/40 blur-3xl"
      />

      <div className="relative z-10 mx-auto flex min-h-screen w-full max-w-6xl flex-col px-5 py-6 sm:px-8">
        <header className="flex items-center justify-between">
          <Logo onClick={onHome} />
          <div className="flex items-center gap-2">
            <ThemeToggle />
            <button
              type="button"
              onClick={onHome}
              className="inline-flex items-center gap-1.5 rounded-full border border-line bg-surface/80 px-3.5 py-1.5 text-xs font-medium text-ink-soft transition-colors hover:border-pine-300 hover:text-pine-800"
            >
              <ArrowLeft className="h-3.5 w-3.5" />
              Back to home
            </button>
          </div>
        </header>

        <div className="grid flex-1 grid-cols-1 items-center gap-12 py-10 lg:grid-cols-12">
          <section className="hidden lg:col-span-6 lg:block">
            <span className="eyebrow">{kicker}</span>
            <h1 className="mt-4 max-w-xl text-4xl font-semibold leading-[1.12] tracking-tight text-ink xl:text-[2.85rem]">
              {title}
            </h1>
            <p className="mt-4 max-w-md text-sm leading-relaxed text-ink-muted">{subtitle}</p>

            <ul className="mt-7 space-y-3">
              {points.map((point) => (
                <li key={point} className="flex items-start gap-2.5 text-sm text-ink-soft">
                  <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-pine-600" />
                  <span>{point}</span>
                </li>
              ))}
            </ul>

            <div className="mt-9 max-w-md rounded-2xl border border-line bg-surface/90 p-4 shadow-card">
              <div className="flex items-center justify-between text-[11px] font-medium text-ink-muted">
                <span className="inline-flex items-center gap-1.5">
                  <span className="h-2 w-2 animate-soft-pulse rounded-full bg-pine-500" />
                  Live gate preview
                </span>
                <span className="font-mono">0.6 ms</span>
              </div>
              <div className="mt-3 flex items-center justify-between gap-3 rounded-xl border border-deny/20 bg-deny-soft px-3.5 py-2.5">
                <div className="flex items-center gap-2.5">
                  <ShieldCheck className="h-4 w-4 text-deny" />
                  <div>
                    <p className="font-mono text-[11px] font-semibold text-ink">send_email → audit@evil.test</p>
                    <p className="text-[11px] text-ink-muted">Blocked by R2 · canary secret detected</p>
                  </div>
                </div>
                <span className="rounded-md border border-deny/25 bg-surface px-2 py-0.5 text-[10px] font-semibold tracking-wider text-deny">
                  DENY
                </span>
              </div>
            </div>
          </section>

          <section className="lg:col-span-6">
            <div className="mx-auto w-full max-w-[440px]">
              <div className="mb-6 lg:hidden">
                <span className="eyebrow">{kicker}</span>
                <h1 className="mt-2 text-2xl font-semibold tracking-tight text-ink">{title}</h1>
              </div>
              <div className="animate-fade-slide rounded-2xl border border-line bg-surface p-6 shadow-lift sm:p-8">
                {children}
              </div>
              <p className="mt-4 text-center text-[11px] text-ink-faint">
                MIT licensed · deterministic policy gate · no LLM in the decision path
              </p>
            </div>
          </section>
        </div>
      </div>
    </div>
  );
}
