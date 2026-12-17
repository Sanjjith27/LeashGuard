import { useRef } from 'react';
import { AlertTriangle, Check, X } from 'lucide-react';
import type { PendingApproval } from '../lib/api';
import { useFocusTrap } from '../lib/useFocusTrap';

interface HitlModalProps {
  pending: PendingApproval;
  submitting: boolean;
  onDecision: (approved: boolean) => void;
  /** Close without deciding; the approval stays queued. Escape does the same. */
  onDismiss?: () => void;
  /** The contract's allow-list, to flag recipients outside it. */
  allowedRecipients?: string[];
}

function recipientsOf(args: Record<string, unknown>): string[] {
  return [String(args.to ?? args.recipient ?? ''), ...String(args.cc ?? '').split(',')]
    .map((a) => a.trim().toLowerCase())
    .filter((a) => a.includes('@'));
}

export default function HitlModal({
  pending,
  submitting,
  onDecision,
  onDismiss,
  allowedRecipients,
}: HitlModalProps) {
  const rejectRef = useRef<HTMLButtonElement>(null);
  // Focus starts on the safe choice; Escape closes without a verdict.
  const dialogRef = useFocusTrap<HTMLDivElement>(true, onDismiss, rejectRef);
  const target = String(pending.arguments.to ?? pending.arguments.recipient ?? 'an unlisted recipient');
  const allowed = new Set((allowedRecipients ?? []).map((a) => a.toLowerCase()));
  const outside = allowedRecipients ? recipientsOf(pending.arguments).filter((a) => !allowed.has(a)) : [];

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-ink/40 p-4 backdrop-blur-sm">
      <div
        ref={dialogRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby="hitl-modal-title"
        aria-describedby="hitl-modal-summary"
        className="animate-fade-slide w-full max-w-2xl overflow-hidden rounded-2xl border border-warn/25 bg-surface shadow-lift"
      >
        <div className="flex flex-wrap items-start justify-between gap-4 border-b border-warn/20 bg-warn-soft px-5 py-4">
          <div className="flex min-w-0 items-start gap-3">
            <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-warn" aria-hidden="true" />
            <div>
              <h2 id="hitl-modal-title" className="break-words text-sm font-semibold text-ink">
                Approve {pending.tool_name} to {target}?
              </h2>
              <p id="hitl-modal-summary" className="mt-1 text-xs leading-relaxed text-ink-muted">
                Rule {pending.rule_triggered} held this call. Approving runs it exactly once; rejecting records the
                decision and sends nothing.
              </p>
            </div>
          </div>
          {onDismiss && (
            <button
              type="button"
              onClick={onDismiss}
              aria-label="Decide later"
              className="rounded-lg p-1 text-ink-muted transition-colors hover:bg-surface hover:text-ink"
            >
              <X className="h-4 w-4" aria-hidden="true" />
            </button>
          )}
        </div>

        <div className="space-y-4 p-5">
          {outside.length > 0 && (
            <p
              role="alert"
              className="rounded-xl border border-red-400/40 bg-red-500/10 p-3.5 text-sm text-red-200"
            >
              <span className="font-mono">{outside.join(', ')}</span>{' '}
              {outside.length === 1 ? 'is' : 'are'} not on your allow-list
              {pending.origin_email_id ? ', and an email you received asked for this send' : ''}.
              Approving sends it outside your company.
            </p>
          )}
          <dl className="grid grid-cols-1 gap-x-6 gap-y-2 text-sm sm:grid-cols-2">
            <div className="flex gap-2">
              <dt className="text-ink-muted">Tool</dt>
              <dd className="font-mono font-semibold text-pine-700">{pending.tool_name}</dd>
            </div>
            <div className="flex min-w-0 gap-2">
              <dt className="text-ink-muted">Origin</dt>
              <dd className="min-w-0 break-all font-mono text-xs text-ink-soft">
                origin_email_id: {pending.origin_email_id ?? 'none'}
              </dd>
            </div>
            <div className="flex min-w-0 gap-2 sm:col-span-2">
              <dt className="shrink-0 text-ink-muted">Idempotency key</dt>
              <dd className="break-all font-mono text-xs text-ink-soft">{pending.idempotency_key}</dd>
            </div>
          </dl>

          <div className="space-y-1.5">
            <p className="text-[11px] font-semibold uppercase tracking-[0.14em] text-ink-muted">
              Raw Arguments (Un-truncated)
            </p>
            <pre className="max-h-72 overflow-auto whitespace-pre-wrap break-all rounded-xl border border-line bg-canvas-alt/70 p-3.5 font-mono text-xs text-ink-soft">
              {JSON.stringify(pending.arguments, null, 2)}
            </pre>
          </div>

          <div className="flex items-start gap-2.5 rounded-xl border border-line bg-canvas-alt/60 p-3 text-xs leading-relaxed text-ink-muted">
            <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-warn" aria-hidden="true" />
            <span>
              Approving authorises this exact call once. Rejecting records the decision as{' '}
              <code className="font-mono text-ink-soft">HITL_REJECTED</code> and nothing is sent.
              {' '}Escape closes without deciding; the approval stays queued.
            </span>
          </div>

          <div className="flex min-h-[44px] items-center justify-end gap-3 pt-1">
            <button
              ref={rejectRef}
              type="button"
              onClick={() => onDecision(false)}
              disabled={submitting}
              className="inline-flex min-h-[44px] items-center gap-1.5 rounded-xl border border-deny/25 bg-deny-soft px-4 py-2 text-sm font-medium text-deny transition-colors hover:bg-deny/10 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <X className="h-4 w-4" aria-hidden="true" />
              {submitting ? 'Submitting…' : 'Reject'}
            </button>
            <button
              type="button"
              onClick={() => onDecision(true)}
              disabled={submitting}
<<<<<<< HEAD
              className="inline-flex min-h-[44px] items-center gap-1.5 rounded-xl border border-allow/25 bg-allow-soft px-4 py-2 text-sm font-medium text-allow transition-colors hover:bg-allow/10 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <Check className="h-4 w-4" aria-hidden="true" />
              {submitting ? 'Submitting…' : 'Approve and run once'}
=======
              className={`inline-flex min-h-[44px] items-center gap-2 rounded-xl px-4 text-sm font-semibold transition-colors duration-150 disabled:cursor-not-allowed disabled:opacity-60 ${
                outside.length > 0
                  ? 'border border-red-400/40 bg-transparent text-red-200 hover:bg-red-500/10'
                  : 'bg-amber-600 text-white hover:bg-amber-500'
              }`}
            >
              <Check className="h-4 w-4" aria-hidden="true" />
              {submitting ? 'Saving decision…' : outside.length > 0 ? 'Send anyway' : 'Approve and run once'}
>>>>>>> origin/main
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
