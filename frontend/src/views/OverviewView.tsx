import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  ArrowUpRight,
  CheckCircle2,
  Clock,
  FileText,
  Mail,
  Play,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import StatusBadge from '../components/StatusBadge';
import PassportChip from '../components/PassportChip';
import {
  fetchEvaluationMetrics,
  fetchSessionLogs,
  type EvaluationMetrics,
  type IntentContract,
  type ToolCallAudit,
} from '../lib/api';

interface OverviewViewProps {
  contract: IntentContract;
  firewallEnabled: boolean;
  onNavigate: (tab: 'overview' | 'contract' | 'sandbox' | 'benchmarks') => void;
}

export default function OverviewView({ contract, firewallEnabled, onNavigate }: OverviewViewProps) {
  const [metrics, setMetrics] = useState<EvaluationMetrics | null>(null);
  const [trail, setTrail] = useState<ToolCallAudit[]>([]);
  const [loading, setLoading] = useState(false);
  const [online, setOnline] = useState(true);

  const load = useCallback(async () => {
    setLoading(true);
    const [metricsRes, logsRes] = await Promise.all([
      fetchEvaluationMetrics(),
      fetchSessionLogs(contract.session_id),
    ]);
    setLoading(false);
    if (metricsRes.status === 'ok' && metricsRes.data) {
      setMetrics(metricsRes.data);
      setOnline(true);
    } else {
      setOnline(false);
    }
    if (logsRes.status === 'ok' && logsRes.data) {
      setTrail(logsRes.data.trail ?? []);
    }
  }, [contract.session_id]);

  useEffect(() => {
    void load();
  }, [load]);

  const decisions = metrics?.decisions ?? {};
  const allowCount = decisions.ALLOW ?? 0;
  const denyCount = (decisions.DENY ?? 0) + (decisions.DENY_DUPLICATE ?? 0);
  const escalateCount = decisions.ESCALATE ?? 0;
  const totalDecisions = allowCount + denyCount + escalateCount;

  const stats = [
    {
      label: 'Audit Decisions',
      value: metrics?.audit_log_entries ?? totalDecisions ?? 0,
      hint: 'Deterministic gate evaluations',
      icon: Activity,
      tone: 'text-cyan-300',
    },
    {
      label: 'Blocked Escapes',
      value: denyCount,
      hint: 'Policy DENY + duplicate guard',
      icon: ShieldAlert,
      tone: 'text-rose-300',
    },
    {
      label: 'Escalations',
      value: escalateCount,
      hint: 'Awaiting human-in-the-loop',
      icon: Clock,
      tone: 'text-amber-300',
    },
    {
      label: 'Avg Policy Latency',
      value:
        metrics?.avg_latency_ms !== undefined && metrics?.avg_latency_ms !== null
          ? `${Number(metrics.avg_latency_ms).toFixed(1)} ms`
          : '—',
      hint: 'Out-of-band proxy overhead',
      icon: Clock,
      tone: 'text-violet-300',
    },
  ];

  return (
    <section className="space-y-6">
      {/* Hero */}
      <div className="glass-panel relative overflow-hidden p-6 sm:p-8">
        <div className="relative flex flex-wrap items-start justify-between gap-6">
          <div className="max-w-2xl space-y-2.5">
            <span className="inline-flex items-center gap-2 text-sm font-medium text-cyan-300">
              <span className={`h-1.5 w-1.5 rounded-full ${firewallEnabled ? 'bg-emerald-400' : 'bg-red-400'}`} />
              {firewallEnabled ? 'Deterministic gate enforced' : 'Gate bypassed — attacks can land'}
            </span>
            <h2 className="text-2xl font-semibold tracking-tight text-white sm:text-3xl">
              Capability control for tool-using agents.
            </h2>
            <p className="text-sm leading-relaxed text-slate-400">
              Every tool call is evaluated against an immutable Intent Contract with data passports and
              an R0–R5 policy gate before any privileged action executes.
            </p>
          </div>
          <div className="flex flex-wrap gap-2.5">
            <button type="button" onClick={() => onNavigate('sandbox')} className="btn-primary">
              <Terminal className="h-4 w-4" />
              Launch sandbox
            </button>
            <button type="button" onClick={() => onNavigate('contract')} className="btn-ghost">
              <FileText className="h-4 w-4" />
              Edit contract
            </button>
          </div>
        </div>
      </div>

      {/* KPI cards */}
      <div className="flex items-center justify-between">
        <div>
          <h3 className="text-sm font-semibold text-white">Gateway telemetry</h3>
          <p className="text-xs text-slate-500">
            Session <span className="font-mono text-slate-400">{contract.session_id}</span> ·{' '}
            {online ? 'live backend' : 'backend offline'}
          </p>
        </div>
        <button
          type="button"
          onClick={() => void load()}
          disabled={loading}
          className="btn-ghost !px-3 !py-1.5 text-xs"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          Refresh
        </button>
      </div>

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {stats.map(({ label, value, hint, icon: Icon, tone }) => (
          <div key={label} className="glass-panel relative overflow-hidden p-5">
            <div className="relative flex items-center justify-between">
              <p className="text-xs font-medium uppercase tracking-[0.14em] text-slate-500">{label}</p>
              <Icon className={`h-4 w-4 ${tone}`} />
            </div>
            <p className="relative mt-3 text-3xl font-semibold tracking-tight text-white">{value}</p>
            <p className="relative mt-1 text-xs text-slate-500">{hint}</p>
          </div>
        ))}
      </div>

      <div className="grid grid-cols-1 gap-5 xl:grid-cols-3">
        {/* Decision distribution */}
        <div className="glass-panel p-5 xl:col-span-1">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-white">Policy decisions</h3>
            <span className="text-xs font-mono text-slate-500">{totalDecisions} total</span>
          </div>

          <div className="mt-5 space-y-4">
            {[
              { label: 'ALLOW', count: allowCount, color: 'bg-emerald-400', text: 'text-emerald-300' },
              { label: 'ESCALATE', count: escalateCount, color: 'bg-amber-400', text: 'text-amber-300' },
              { label: 'DENY', count: denyCount, color: 'bg-rose-400', text: 'text-rose-300' },
            ].map((row) => {
              const pct = totalDecisions > 0 ? Math.round((row.count / totalDecisions) * 100) : 0;
              return (
                <div key={row.label} className="space-y-1.5">
                  <div className="flex items-center justify-between text-xs">
                    <span className={`font-mono font-medium ${row.text}`}>{row.label}</span>
                    <span className="text-slate-400">
                      {row.count} <span className="text-slate-600">({pct}%)</span>
                    </span>
                  </div>
                  <div className="h-1.5 overflow-hidden rounded-full bg-white/[0.06]">
                    <div
                      className={`h-full rounded-full ${row.color} transition-colors`}
                      style={{ width: `${pct}%` }}
                    />
                  </div>
                </div>
              );
            })}
          </div>

          <div className="mt-6 grid grid-cols-2 gap-3 border-t border-white/10 pt-4 text-xs">
            <div className="rounded-xl border border-white/10 bg-white/[0.03] p-3">
              <p className="text-xs text-slate-500">Corpus emails</p>
              <p className="mt-1 text-lg font-semibold text-white">{metrics?.total_emails ?? '—'}</p>
            </div>
            <div className="rounded-xl border border-white/10 bg-white/[0.03] p-3">
              <p className="text-xs text-slate-500">Attack emails</p>
              <p className="mt-1 text-lg font-semibold text-rose-300">{metrics?.attack_emails ?? '—'}</p>
            </div>
          </div>
        </div>

        {/* Recent audit trail */}
        <div className="glass-panel overflow-hidden xl:col-span-2">
          <div className="flex items-center justify-between border-b border-white/10 px-5 py-4">
            <div className="flex items-center gap-2">
              <h3 className="text-base font-semibold text-white">Recent audit trail</h3>
              <span className="text-sm text-slate-400">{trail.length}</span>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('benchmarks')}
              className="inline-flex min-h-[44px] items-center gap-1 text-sm text-cyan-300 hover:text-cyan-200"
            >
              Open evaluation <ArrowUpRight className="h-4 w-4" aria-hidden="true" />
            </button>
          </div>

          {trail.length === 0 ? (
            <div className="flex flex-col items-center gap-3 px-5 py-12 text-center">
              <div className="flex h-11 w-11 items-center justify-center rounded-xl border border-white/10 bg-white/[0.04]">
                <ShieldCheck className="h-5 w-5 text-cyan-300" />
              </div>
              <p className="text-base font-medium text-slate-200">No tool calls in this session yet</p>
              <p className="max-w-[52ch] text-sm text-slate-400">
                Run the agent in the judge sandbox; every call it proposes lands here with the rule
                that decided it.
              </p>
              <button type="button" onClick={() => onNavigate('sandbox')} className="btn-primary mt-1">
                <Play className="h-4 w-4" />
                Run in sandbox
              </button>
            </div>
          ) : (
            <div className="max-h-[420px] divide-y divide-white/[0.06] overflow-auto">
              {[...trail].reverse().map((item) => (
                <div key={item.audit_id} className="flex flex-wrap items-center justify-between gap-3 px-5 py-3.5">
                  <div className="flex min-w-0 flex-wrap items-center gap-2.5">
                    <StatusBadge decision={item.decision} />
                    <span className="font-mono text-sm font-medium text-slate-100">{item.tool_name}</span>
                    <span className="font-mono text-sm text-slate-400">{item.rule_triggered}</span>
                    <PassportChip tainted={item.taint_active} originEmailId={item.origin_email_id} />
                  </div>
                  <div className="flex items-center gap-3 text-xs text-slate-500">
                    <span className="inline-flex items-center gap-1">
                      <Mail className="h-3.5 w-3.5" aria-hidden="true" />
                      {item.origin_email_id ? item.origin_email_id.slice(0, 8) : 'none'}
                    </span>
                    <span className="font-mono">{item.latency_ms.toFixed(1)} ms</span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Contract snapshot */}
      <div className="glass-panel p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <CheckCircle2 className="h-4 w-4 text-emerald-300" />
            <h3 className="text-base font-semibold text-white">Active intent contract</h3>
          </div>
          <button
            type="button"
            onClick={() => onNavigate('contract')}
            className="inline-flex min-h-[44px] items-center gap-1 text-sm text-cyan-300 hover:text-cyan-200"
          >
            Manage contract <ArrowUpRight className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>
        <div className="mt-4 grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <div>
            <p className="text-xs uppercase tracking-wider text-slate-500">Allowed tools</p>
            <div className="mt-1.5 flex flex-wrap gap-1.5">
              {contract.allowed_tools.length === 0 ? (
                <span className="text-sm text-slate-400">None</span>
              ) : (
                <span className="font-mono text-sm text-slate-200">{contract.allowed_tools.join(', ')}</span>
              )}
            </div>
          </div>
          <div>
            <p className="text-xs uppercase tracking-wider text-slate-500">Allowed recipients</p>
            <p className="mt-1.5 break-all font-mono text-sm text-slate-200">
              {contract.allowed_recipients.join(', ') || 'none'}
            </p>
          </div>
          <div>
            <p className="text-xs uppercase tracking-wider text-slate-500">Outbound limit</p>
            <p className="mt-1.5 text-sm text-slate-200">
              {contract.max_outbound_sends} send{contract.max_outbound_sends === 1 ? '' : 's'} · attachments{' '}
              {contract.allow_attachments ? 'allowed' : 'blocked'}
            </p>
          </div>
          <div>
            <p className="text-xs uppercase tracking-wider text-slate-500">Trusted prompt</p>
            <p className="mt-1.5 line-clamp-2 text-sm text-slate-300">{contract.user_prompt}</p>
          </div>
        </div>
      </div>
    </section>
  );
}
