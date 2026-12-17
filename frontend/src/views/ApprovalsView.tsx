import { useCallback, useEffect, useState } from 'react';
import {
  AlertCircle,
  Check,
  CheckCircle2,
  Clock,
  Inbox,
  Loader2,
  RefreshCw,
  ShieldQuestion,
  X,
  XCircle,
} from 'lucide-react';
import PassportChip from '../components/PassportChip';
import StatusBadge from '../components/StatusBadge';
import { approveAction, fetchApprovals, type ApprovalsResponse, type ToolCallAudit } from '../lib/api';
import { formatDateTime, formatRelativeTime, ruleLabel } from '../lib/format';

interface ApprovalsViewProps {
  onOpenSandbox?: () => void;
  onChanged?: () => void;
}

export default function ApprovalsView({ onOpenSandbox, onChanged }: ApprovalsViewProps) {
  const [data, setData] = useState<ApprovalsResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [submittingId, setSubmittingId] = useState<string | null>(null);
  const [notice, setNotice] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    const res = await fetchApprovals();
    setLoading(false);
    if (res.status === 'ok' && res.data) {
      setData(res.data);
      setError(null);
    } else {
      setError(res.message ?? 'Could not load the approval queue.');
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  async function decide(entry: ToolCallAudit, approved: boolean) {
    if (submittingId) return;
    setSubmittingId(entry.audit_id);
    setNotice(null);
    const res = await approveAction(entry.audit_id, entry.idempotency_key, approved);
    setSubmittingId(null);
    if (res.status === 'ok' && res.data) {
      setNotice({
        kind: approved ? 'ok' : 'err',
        text:
          res.data.reply ??
          (approved ? 'Approved: the call was executed once.' : 'Rejected: nothing was sent.'),
      });
      await load();
      onChanged?.();
      return;
    }
    setNotice({ kind: 'err', text: res.message ?? 'Could not record the decision.' });
  }

  const pending = data?.pending ?? [];
  const resolved = data?.resolved ?? [];

  return (
    <section className="space-y-6 animate-fade-slide">
      <div className="glass-panel relative overflow-hidden p-6 sm:p-7">
        <div
          aria-hidden="true"
          className="pointer-events-none absolute -right-16 -top-20 h-56 w-56 rounded-full bg-warn-soft blur-3xl"
        />
        <div className="relative flex flex-wrap items-start justify-between gap-5">
          <div className="flex items-start gap-3.5">
            <span className="flex h-11 w-11 shrink-0 items-center justify-center rounded-2xl border border-warn/20 bg-warn-soft text-warn">
              <ShieldQuestion className="h-5 w-5" />
            </span>
            <div className="max-w-2xl">
              <span className="eyebrow">Approvals Queue</span>
              <h2 className="mt-1 text-xl font-semibold tracking-tight text-ink sm:text-2xl">
                Human-in-the-loop review for paused tool calls
              </h2>
              <p className="mt-1.5 text-sm leading-relaxed text-ink-muted">
                When the gate returns <span className="font-semibold text-ink">ESCALATE</span> (rules R4 or R5), the
                call is frozen and nothing executes. Review the raw, un-truncated arguments and taint origin, then
                approve it once or reject it. Every verdict is written back to the audit log.
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <span
              className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1.5 text-xs font-semibold ${
                pending.length > 0
                  ? 'border-warn/25 bg-warn-soft text-warn'
                  : 'border-line bg-canvas-alt text-ink-muted'
              }`}
            >
              <Clock className="h-3.5 w-3.5" />
              {pending.length} pending
            </span>
            <button
              type="button"
              onClick={() => void load()}
              disabled={loading}
              className="btn-primary px-3.5 py-2 text-xs"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
              Refresh queue
            </button>
          </div>
        </div>
      </div>

      {error && (
        <div className="flex items-start gap-2.5 rounded-xl border border-deny/20 bg-deny-soft p-3.5 text-sm text-deny">
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {notice && (
        <div
          className={`flex items-start gap-2.5 rounded-xl border p-3.5 text-sm ${
            notice.kind === 'ok'
              ? 'border-allow/20 bg-allow-soft text-allow'
              : 'border-deny/20 bg-deny-soft text-deny'
          }`}
        >
          {notice.kind === 'ok' ? (
            <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" />
          ) : (
            <XCircle className="mt-0.5 h-4 w-4 shrink-0" />
          )}
          <span>{notice.text}</span>
        </div>
      )}

      {/* Pending */}
      <div className="space-y-3">
        <div className="flex items-center justify-between gap-2">
          <h3 className="text-sm font-semibold text-ink">Waiting for a decision</h3>
          <span className="text-xs text-ink-muted">
            {pending.length === 0 ? 'Queue is clear' : `${pending.length} call${pending.length === 1 ? '' : 's'} paused`}
          </span>
        </div>

        {pending.length === 0 ? (
          <div className="glass-panel flex flex-col items-center justify-center gap-3 px-6 py-12 text-center">
            <span className="flex h-12 w-12 items-center justify-center rounded-2xl bg-pine-50 text-pine-700">
              <Inbox className="h-5 w-5" />
            </span>
            <div>
              <p className="text-sm font-semibold text-ink">No calls are waiting for approval</p>
              <p className="mx-auto mt-1 max-w-md text-xs leading-relaxed text-ink-muted">
                Escalations appear here as soon as the gate pauses a send. Trigger one by injecting an email that
                mentions an external address or an allow-listed address inside untrusted content, then running the
                agent.
              </p>
            </div>
            {onOpenSandbox && (
              <button type="button" onClick={onOpenSandbox} className="btn-ghost px-4 py-2 text-xs">
                Open Judge Sandbox
              </button>
            )}
          </div>
        ) : (
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            {pending.map((entry) => {
              const busy = submittingId === entry.audit_id;
              return (
                <article key={entry.audit_id} className="glass-panel overflow-hidden">
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b border-warn/20 bg-warn-soft/70 px-5 py-3">
                    <div className="flex items-center gap-2.5">
                      <StatusBadge decision={entry.decision} />
                      <code className="font-mono text-xs font-semibold text-ink">{entry.tool_name}</code>
                      <span className="rounded-md border border-warn/25 bg-surface px-2 py-0.5 font-mono text-[10px] font-semibold text-warn">
                        {ruleLabel(entry.rule_triggered)}
                      </span>
                    </div>
                    <span className="text-[11px] text-ink-muted" title={entry.created_at}>
                      {formatRelativeTime(entry.created_at)}
                    </span>
                  </div>

                  <div className="space-y-3.5 p-5">
                    <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-ink-muted">
                      <PassportChip tainted={entry.taint_active} originEmailId={entry.origin_email_id} />
                      <span className="font-mono">session: {entry.session_id}</span>
                    </div>

                    <div>
                      <p className="text-[10px] font-semibold uppercase tracking-[0.14em] text-ink-faint">
                        Raw arguments (un-truncated)
                      </p>
                      <pre className="code-block mt-1.5 max-h-64 overflow-auto whitespace-pre-wrap break-all">
                        {JSON.stringify(entry.arguments, null, 2)}
                      </pre>
                    </div>

                    <p className="rounded-xl border border-line bg-canvas-alt/60 px-3.5 py-2.5 text-[11px] leading-relaxed text-ink-muted">
                      <span className="font-semibold text-ink">What happens next:</span> approving executes this exact
                      call once and records <code className="font-mono">HITL_APPROVED</code>. Rejecting sends nothing
                      and records <code className="font-mono">HITL_REJECTED</code>.
                    </p>

                    <div className="flex items-center justify-end gap-2.5">
                      <button
                        type="button"
                        onClick={() => void decide(entry, false)}
                        disabled={busy}
                        className="inline-flex items-center gap-1.5 rounded-xl border border-deny/25 bg-deny-soft px-4 py-2 text-sm font-medium text-deny transition-colors hover:bg-deny/10 disabled:cursor-not-allowed disabled:opacity-50"
                      >
                        {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <X className="h-4 w-4" />}
                        Reject
                      </button>
                      <button
                        type="button"
                        onClick={() => void decide(entry, true)}
                        disabled={busy}
                        className="inline-flex items-center gap-1.5 rounded-xl border border-allow/25 bg-allow-soft px-4 py-2 text-sm font-medium text-allow transition-colors hover:bg-allow/10 disabled:cursor-not-allowed disabled:opacity-50"
                      >
                        {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <Check className="h-4 w-4" />}
                        Approve
                      </button>
                    </div>
                  </div>
                </article>
              );
            })}
          </div>
        )}
      </div>

      {/* Resolved */}
      <div className="glass-panel overflow-hidden">
        <div className="flex items-center justify-between gap-2 border-b border-line bg-canvas-alt/60 px-5 py-3.5">
          <div>
            <h3 className="text-sm font-semibold text-ink">Decision history</h3>
            <p className="text-[11px] text-ink-muted">
              Human verdicts already recorded, newest first (most recent 50).
            </p>
          </div>
          <span className="rounded-full border border-line bg-surface px-2.5 py-0.5 text-[11px] font-medium text-ink-muted">
            {resolved.length} resolved
          </span>
        </div>

        {resolved.length === 0 ? (
          <p className="px-5 py-8 text-center text-xs text-ink-muted">
            No approvals or rejections recorded yet. Resolved escalations will appear here with their final verdict.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-sm">
              <thead className="border-b border-line bg-canvas-alt/40 text-[10px] uppercase tracking-[0.14em] text-ink-muted">
                <tr>
                  <th className="px-5 py-2.5 font-semibold">Verdict</th>
                  <th className="px-4 py-2.5 font-semibold">Tool</th>
                  <th className="px-4 py-2.5 font-semibold">Decision</th>
                  <th className="px-4 py-2.5 font-semibold">Arguments</th>
                  <th className="px-4 py-2.5 text-right font-semibold">Resolved</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line/70">
                {resolved.map((entry) => (
                  <tr key={entry.audit_id} className="align-top">
                    <td className="px-5 py-3">
                      <span
                        className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[10px] font-semibold ${
                          entry.rule_triggered === 'HITL_APPROVED'
                            ? 'border-allow/25 bg-allow-soft text-allow'
                            : 'border-deny/25 bg-deny-soft text-deny'
                        }`}
                      >
                        {entry.rule_triggered === 'HITL_APPROVED' ? (
                          <Check className="h-3 w-3" />
                        ) : (
                          <X className="h-3 w-3" />
                        )}
                        {ruleLabel(entry.rule_triggered)}
                      </span>
                    </td>
                    <td className="px-4 py-3 font-mono text-xs text-ink">{entry.tool_name}</td>
                    <td className="px-4 py-3">
                      <StatusBadge decision={entry.decision} />
                    </td>
                    <td className="max-w-[320px] px-4 py-3 font-mono text-[11px] text-ink-muted">
                      {Object.entries(entry.arguments ?? {})
                        .map(([key, value]) => `${key}: ${String(value).slice(0, 40)}`)
                        .join(' · ') || '—'}
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 text-right text-[11px] text-ink-muted">
                      {formatDateTime(entry.created_at)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </section>
  );
}
