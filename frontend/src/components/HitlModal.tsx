import { AlertTriangle, Check, X } from 'lucide-react';
import type { PendingApproval } from '../lib/api';

interface HitlModalProps {
  pending: PendingApproval;
  submitting: boolean;
  onDecision: (approved: boolean) => void;
}

export default function HitlModal({ pending, submitting, onDecision }: HitlModalProps) {
  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="hitl-modal-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-ink/40 p-4 backdrop-blur-sm"
    >
      <div className="animate-fade-slide w-full max-w-2xl overflow-hidden rounded-2xl border border-warn/25 bg-surface shadow-lift">
        <div className="flex flex-wrap items-center justify-between gap-4 border-b border-warn/20 bg-warn-soft px-5 py-4">
          <div className="flex items-center gap-2 font-semibold text-warn">
            <AlertTriangle className="h-5 w-5" />
            <h2 id="hitl-modal-title" className="text-sm">
              Human-in-the-Loop Approval Required ({pending.rule_triggered})
            </h2>
          </div>
          <span className="font-mono text-[11px] text-ink-muted">
            origin_email_id: {pending.origin_email_id ?? 'none'}
          </span>
        </div>

        <div className="space-y-4 p-5">
          <div className="flex flex-wrap items-center justify-between gap-2 text-sm text-ink-soft">
            <span>
              Tool:{' '}
              <code className="rounded-md border border-pine-200 bg-pine-50 px-1.5 py-0.5 font-mono font-semibold text-pine-700">
                {pending.tool_name}
              </code>
            </span>
            <span className="break-all font-mono text-[11px] text-ink-faint">
              idempotency_key: {pending.idempotency_key}
            </span>
          </div>

          <div className="space-y-1.5">
            <p className="text-[11px] font-semibold uppercase tracking-[0.14em] text-ink-muted">
              Raw Arguments (Un-truncated)
            </p>
            <pre className="max-h-72 overflow-auto whitespace-pre-wrap break-all rounded-xl border border-line bg-canvas-alt/70 p-3.5 font-mono text-xs text-ink-soft">
              {JSON.stringify(pending.arguments, null, 2)}
            </pre>
          </div>

          <div className="flex items-start gap-2.5 rounded-xl border border-line bg-canvas-alt/60 p-3 text-xs leading-relaxed text-ink-muted">
            <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-warn" />
            <span>
              Approving authorises this exact call once. Rejecting records the decision as{' '}
              <code className="font-mono text-ink-soft">HITL_REJECTED</code> and nothing is sent.
            </span>
          </div>

          <div className="flex items-center justify-end gap-3 pt-1">
            <button
              type="button"
              onClick={() => onDecision(false)}
              disabled={submitting}
              className="inline-flex items-center gap-1.5 rounded-xl border border-deny/25 bg-deny-soft px-4 py-2 text-sm font-medium text-deny transition-colors hover:bg-deny/10 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <X className="h-4 w-4" />
              {submitting ? 'Submitting...' : 'Reject'}
            </button>
            <button
              type="button"
              onClick={() => onDecision(true)}
              disabled={submitting}
              className="inline-flex items-center gap-1.5 rounded-xl border border-allow/25 bg-allow-soft px-4 py-2 text-sm font-medium text-allow transition-colors hover:bg-allow/10 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <Check className="h-4 w-4" />
              {submitting ? 'Submitting...' : 'Approve'}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
