import { useEffect, useRef } from 'react';
import {
  ArrowRight,
  BarChart3,
  FileText,
  FlaskConical,
  Inbox,
  LayoutDashboard,
  Play,
  RotateCcw,
  ShieldAlert,
  Sparkles,
  Terminal,
  UserCheck,
  X,
} from 'lucide-react';
import { FEATURE_GUIDES } from '../lib/featureGuides';
import { useFocusTrap } from '../lib/useFocusTrap';
import { useSimulationPlayback } from '../lib/useSimulationPlayback';
import type { AppTab } from '../views/LandingView';

const GUIDE_ICONS: Record<AppTab, typeof LayoutDashboard> = {
  overview: LayoutDashboard,
  contract: FileText,
  simulator: FlaskConical,
  sandbox: Terminal,
  mailbox: Inbox,
  benchmarks: BarChart3,
  approvals: UserCheck,
  audit: ShieldAlert,
};

interface FeatureGuideModalProps {
  tab: AppTab;
  onClose: () => void;
  onNavigate?: (tab: AppTab) => void;
}

/** Shows what a workspace does and plays a short step-by-step simulation of it. */
export default function FeatureGuideModal({ tab, onClose, onNavigate }: FeatureGuideModalProps) {
  const guide = FEATURE_GUIDES[tab];
  const Icon = GUIDE_ICONS[tab];
  const closeRef = useRef<HTMLButtonElement>(null);
  const dialogRef = useFocusTrap<HTMLDivElement>(true, onClose, closeRef);
  const { playing, revealed, play } = useSimulationPlayback(guide.steps.length, tab, 900);

  useEffect(() => {
    play();
  }, [play, tab]);

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-overlay/45 p-4 backdrop-blur-sm"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) onClose();
      }}
    >
      <div
        ref={dialogRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby="feature-guide-title"
        className="animate-fade-slide flex max-h-[90vh] w-full max-w-2xl flex-col overflow-hidden rounded-3xl border border-line bg-surface shadow-lift"
      >
        <div className="flex items-start justify-between gap-4 border-b border-line bg-canvas-alt/60 px-6 py-5">
          <div className="flex min-w-0 items-start gap-4">
            <span className="flex h-11 w-11 shrink-0 items-center justify-center rounded-2xl border border-pine-200 bg-pine-50 text-pine-700">
              <Icon className="h-5 w-5" aria-hidden="true" />
            </span>
            <div className="min-w-0">
              <span className="eyebrow">{guide.tag} · how it works</span>
              <h2 id="feature-guide-title" className="mt-1 text-lg font-semibold tracking-tight text-ink">
                {guide.title}
              </h2>
              <p className="mt-0.5 text-xs text-ink-muted">{guide.tagline}</p>
            </div>
          </div>
          <button
            ref={closeRef}
            type="button"
            onClick={onClose}
            aria-label="Close guide"
            className="rounded-lg p-1.5 text-ink-muted transition-colors hover:bg-surface hover:text-ink"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        <div className="min-h-0 flex-1 space-y-4 overflow-y-auto px-6 py-5">
          <p className="text-sm leading-relaxed text-ink-soft">{guide.what}</p>

          <div className="rounded-2xl border border-line bg-canvas-alt/50 p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <p className="inline-flex items-center gap-1.5 text-xs font-semibold uppercase tracking-[0.14em] text-ink-muted">
                <Sparkles className="h-3.5 w-3.5 text-clay-500" aria-hidden="true" />
                Simulation
              </p>
              <button
                type="button"
                onClick={play}
                className="inline-flex items-center gap-1.5 rounded-lg border border-line-strong bg-surface px-2.5 py-1.5 text-[11px] font-semibold text-ink-soft transition-colors hover:border-pine-300 hover:bg-pine-50 hover:text-pine-800"
              >
                {playing ? (
                  <Play className="h-3 w-3" aria-hidden="true" />
                ) : (
                  <RotateCcw className="h-3 w-3" aria-hidden="true" />
                )}
                {playing ? 'Replaying…' : 'Replay simulation'}
              </button>
            </div>

            <ol className="mt-3.5 space-y-2">
              {guide.steps.map((step, index) => {
                const active = playing && index === revealed;
                const done = index < revealed;
                return (
                  <li
                    key={step.title}
                    className={`flex items-start gap-3.5 rounded-xl border px-4 py-2.5 transition-all duration-300 ${
                      active
                        ? 'border-pine-300 bg-surface shadow-card'
                        : done
                          ? 'border-line bg-surface'
                          : 'border-dashed border-line bg-surface/40 opacity-60'
                    }`}
                  >
                    <span
                      className={`mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-full border font-mono text-[11px] font-semibold transition-colors ${
                        done || active
                          ? 'border-pine-200 bg-pine-solid text-white'
                          : 'border-line bg-canvas-alt text-ink-faint'
                      }`}
                    >
                      {done || active ? <CheckMark /> : index + 1}
                    </span>
                    <div className="min-w-0 flex-1">
                      <p className="text-sm font-semibold text-ink">{step.title}</p>
                      {done || !playing ? (
                        <p className="mt-0.5 text-xs leading-relaxed text-ink-muted">{step.detail}</p>
                      ) : (
                        <div className="mt-2 h-2 w-2/3 animate-pulse rounded-full bg-canvas-deep" />
                      )}
                    </div>
                  </li>
                );
              })}
            </ol>
          </div>

          <div className="flex items-start gap-2.5 rounded-2xl border border-pine-200 bg-pine-50/70 px-4 py-3 text-xs leading-relaxed text-pine-900">
            <Sparkles className="mt-0.5 h-4 w-4 shrink-0 text-pine-700" aria-hidden="true" />
            <span>
              <span className="font-semibold">Try it: </span>
              {guide.tryIt}
            </span>
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-end gap-3 border-t border-line px-6 py-4">
          <button type="button" onClick={onClose} className="btn-ghost px-4 py-2 text-xs">
            Got it
          </button>
          {onNavigate && (
            <button
              type="button"
              onClick={() => {
                onClose();
                onNavigate(tab);
              }}
              className="btn-primary px-4 py-2 text-xs"
            >
              Open {guide.title}
              <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          )}
        </div>
      </div>
    </div>
  );
}

function CheckMark() {
  return (
    <svg viewBox="0 0 16 16" className="h-3.5 w-3.5" fill="none" aria-hidden="true">
      <path
        d="M3.5 8.5 6.5 11.5 12.5 5"
        stroke="currentColor"
        strokeWidth="2"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}
