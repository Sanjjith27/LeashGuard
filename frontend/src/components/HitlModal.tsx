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
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm"
    >
      <div className="w-full max-w-2xl overflow-hidden rounded-2xl border border-amber-400/40 bg-obsidian-900 shadow-glow">
        <div className="flex flex-wrap items-center justify-between gap-4 border-b border-amber-400/25 bg-amber-500/10 px-5 py-4">
          <div className="flex items-center gap-2 font-semibold text-amber-300">
            <AlertTriangle className="h-5 w-5" />
            <h2 id="hitl-modal-title" className="text-sm">
              Human-in-the-Loop Approval Required ({pending.rule_triggered})
            </h2>
          </div>
          <span className="font-mono text-[11px] text-slate-400">
            origin_email_id: {pending.origin_email_id ?? 'none'}
          </span>
        </div>

        <div className="space-y-4 p-5">
          <div className="flex flex-wrap items-center justify-between gap-2 text-sm text-slate-300">
            <span>
              Tool:{' '}
              <code className="rounded-md border border-white/10 bg-white/[0.05] px-1.5 py-0.5 font-mono font-semibold text-cyan-300">
                {pending.tool_name}
              </code>
            </span>
            <span className="font-mono text-[11px] text-slate-500">
              idempotency_key: {pending.idempotency_key}
            </span>
          </div>

          <div className="space-y-1.5">
            <p className="text-[11px] font-semibold uppercase tracking-[0.14em] text-slate-500">
              Raw Arguments (Un-truncated)
            </p>
            <pre className="max-h-72 overflow-auto whitespace-pre-wrap break-all rounded-xl border border-white/10 bg-obsidian-950 p-3.5 font-mono text-xs text-slate-200">
              {JSON.stringify(pending.arguments, null, 2)}
            </pre>
          </div>

          <div className="flex items-center justify-end gap-3 pt-2">
            <button
              type="button"
              onClick={() => onDecision(false)}
              disabled={submitting}
              className="inline-flex items-center gap-1.5 rounded-xl border border-rose-400/40 bg-rose-500/15 px-4 py-2 text-sm font-medium text-rose-300 transition-colors hover:bg-rose-500/25 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <X className="h-4 w-4" />
              {submitting ? 'Submitting...' : 'Reject'}
            </button>
            <button
              type="button"
              onClick={() => onDecision(true)}
              disabled={submitting}
              className="inline-flex items-center gap-1.5 rounded-xl border border-emerald-400/40 bg-emerald-500/15 px-4 py-2 text-sm font-medium text-emerald-300 transition-colors hover:bg-emerald-500/25 disabled:cursor-not-allowed disabled:opacity-50"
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
