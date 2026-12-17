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
      className="fixed inset-0 z-50 flex items-center justify-center bg-arctic-shell/70 p-4"
    >
      <div className="w-full max-w-2xl rounded-lg bg-white border-2 border-semantic-escalate shadow-xl overflow-hidden">
        <div className="bg-amber-50 border-b border-semantic-escalate/30 px-5 py-4 flex items-center justify-between gap-4">
          <div className="flex items-center gap-2 text-semantic-escalate font-semibold">
            <AlertTriangle className="w-5 h-5" />
            <h2 id="hitl-modal-title">
              Human-in-the-Loop Approval Required ({pending.rule_triggered})
            </h2>
          </div>
          <span className="text-xs font-mono text-slate-600">
            origin_email_id: {pending.origin_email_id ?? 'none'}
          </span>
        </div>

        <div className="p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2 text-sm text-slate-700">
            <span>
              Tool: <code className="font-mono font-semibold text-arctic-shell">{pending.tool_name}</code>
            </span>
            <span className="text-xs font-mono text-slate-500">
              idempotency_key: {pending.idempotency_key}
            </span>
          </div>

          <div className="space-y-1">
            <p className="text-xs font-semibold uppercase tracking-wider text-slate-500">
              Raw Arguments (Un-truncated)
            </p>
            <pre className="bg-arctic-shell text-slate-100 p-3.5 rounded text-xs max-h-72 overflow-auto whitespace-pre-wrap break-all">
              {JSON.stringify(pending.arguments, null, 2)}
            </pre>
          </div>

          <div className="flex items-center justify-end gap-3 pt-2">
            <button
              type="button"
              onClick={() => onDecision(false)}
              disabled={submitting}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-md text-sm font-medium text-white bg-semantic-deny hover:opacity-90 disabled:opacity-50 disabled:cursor-not-allowed"
            >
              <X className="w-4 h-4" />
              {submitting ? 'Submitting...' : 'Reject'}
            </button>
            <button
              type="button"
              onClick={() => onDecision(true)}
              disabled={submitting}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-md text-sm font-medium text-white bg-semantic-allow hover:opacity-90 disabled:opacity-50 disabled:cursor-not-allowed"
            >
              <Check className="w-4 h-4" />
              {submitting ? 'Submitting...' : 'Approve'}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
