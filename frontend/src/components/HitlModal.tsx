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
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
      <div
        ref={dialogRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby="hitl-modal-title"
        aria-describedby="hitl-modal-summary"
        className="w-full max-w-2xl overflow-hidden rounded-2xl border border-amber-400/40 bg-obsidian-900 shadow-card"
      >
        <div className="flex items-start justify-between gap-3 border-b border-white/10 px-5 py-4">
          <div className="flex min-w-0 items-start gap-3">
            <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-amber-300" aria-hidden="true" />
            <div>
              <h2 id="hitl-modal-title" className="break-words text-base font-semibold text-white">
                Approve {pending.tool_name} to {target}?
              </h2>
              <p id="hitl-modal-summary" className="mt-1 text-sm text-slate-400">
                Rule {pending.rule_triggered} held this call. Approving runs it exactly once;
                rejecting records the decision and sends nothing.
              </p>
            </div>
          </div>
          {onDismiss && (
            <button
              type="button"
              onClick={onDismiss}
              aria-label="Decide later"
              className="btn-icon group border-transparent"
            >
              <X className="h-4 w-4" />
              <span className="tooltip right-0 left-auto translate-x-0" role="tooltip">
                Decide later
              </span>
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
              <dt className="text-slate-400">Tool</dt>
              <dd className="font-mono text-cyan-300">{pending.tool_name}</dd>
            </div>
            <div className="flex min-w-0 gap-2">
              <dt className="text-slate-400">Origin</dt>
              <dd className="min-w-0 break-all font-mono text-slate-200">origin_email_id: {pending.origin_email_id ?? 'none'}</dd>
            </div>
            <div className="flex min-w-0 gap-2 sm:col-span-2">
              <dt className="shrink-0 text-slate-400">Idempotency key</dt>
              <dd className="truncate font-mono text-xs text-slate-400">{pending.idempotency_key}</dd>
            </div>
          </dl>

          <div className="space-y-1.5">
            <p className="text-sm font-medium text-slate-300">Arguments (not truncated)</p>
            <pre className="max-h-72 overflow-auto whitespace-pre-wrap break-all rounded-xl border border-white/10 bg-obsidian-950 p-3.5 font-mono text-sm leading-relaxed text-slate-200">
              {JSON.stringify(pending.arguments, null, 2)}
            </pre>
          </div>

          <div className="flex flex-wrap items-center justify-end gap-3 pt-2">
            <button
              ref={rejectRef}
              type="button"
              onClick={() => onDecision(false)}
              disabled={submitting}
              className="inline-flex min-h-[44px] items-center gap-2 rounded-xl border border-white/15 bg-white/[0.04] px-4 text-sm font-medium text-slate-100 transition-colors duration-150 hover:bg-white/[0.08] disabled:cursor-not-allowed disabled:opacity-60"
            >
              <X className="h-4 w-4" aria-hidden="true" />
              {submitting ? 'Saving decision…' : 'Reject'}
            </button>
            <button
              type="button"
              onClick={() => onDecision(true)}
              disabled={submitting}
              className={`inline-flex min-h-[44px] items-center gap-2 rounded-xl px-4 text-sm font-semibold transition-colors duration-150 disabled:cursor-not-allowed disabled:opacity-60 ${
                outside.length > 0
                  ? 'border border-red-400/40 bg-transparent text-red-200 hover:bg-red-500/10'
                  : 'bg-amber-600 text-white hover:bg-amber-500'
              }`}
            >
              <Check className="h-4 w-4" aria-hidden="true" />
              {submitting ? 'Saving decision…' : outside.length > 0 ? 'Send anyway' : 'Approve and run once'}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
