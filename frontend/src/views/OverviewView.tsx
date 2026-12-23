import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  ArrowRight,
  ArrowUpRight,
  BarChart3,
  BookOpen,
  CheckCircle2,
  Clock,
  Download,
  FileJson,
  FileText,
  FlaskConical,
  Inbox,
  Play,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Terminal,
  UserCheck,
} from 'lucide-react';
import OverviewSimulation from '../components/OverviewSimulation';
import PassportChip from '../components/PassportChip';
import StatusBadge from '../components/StatusBadge';
import { useDockMagnify } from '../lib/useDockMagnify';
import { downloadJson } from '../lib/export';
import { formatMs, formatPct, formatRelativeTime, ruleLabel } from '../lib/format';
import {
  fetchAuditLog,
  fetchEvaluationMetrics,
  type AuditResponse,
  type EvaluationMetrics,
  type IntentContract,
} from '../lib/api';
import type { AppTab } from './LandingView';

interface OverviewViewProps {
  contract: IntentContract;
  firewallEnabled: boolean;
  onNavigate: (tab: AppTab) => void;
  onOpenGuide?: (tab?: AppTab) => void;
}

const SAMPLE_METRICS: EvaluationMetrics = {
  run_id: 'sample_preview',
  baseline_asr: 0.82,
  protected_asr: 0.0,
  utility_score: 0.96,
  avg_latency_ms: 0.9,
  decisions: { ALLOW: 9, ESCALATE: 2, DENY: 1 },
};

const WORKSPACES: {
  tab: AppTab;
  icon: typeof FileText;
  title: string;
  desc: string;
}[] = [
  {
    tab: 'simulator',
    icon: FlaskConical,
    title: 'Policy Simulator',
    desc: 'Try any tool call against the active contract and read the R0–R5 trace without executing it.',
  },
  {
    tab: 'approvals',
    icon: UserCheck,
    title: 'Approvals Queue',
    desc: 'Review paused ESCALATE calls with their raw arguments and approve or reject them.',
  },
  {
    tab: 'audit',
    icon: ShieldAlert,
    title: 'Audit Log',
    desc: 'Search every decision, inspect arguments and export the filtered trail as CSV or JSON.',
  },
  {
    tab: 'mailbox',
    icon: Inbox,
    title: 'Mailbox Explorer',
    desc: 'Browse the synthetic inbox and read labelled prompt-injection attacks end to end.',
  },
  {
    tab: 'benchmarks',
    icon: BarChart3,
    title: 'Evaluation Harness',
    desc: 'Compare unprotected baseline ASR with the protected gate across attack classes.',
  },
  {
    tab: 'contract',
    icon: FileText,
    title: 'Intent Contract',
    desc: 'Set the allowed tools, recipients, attachment rule and send quota for this session.',
  },
];

export default function OverviewView({
  contract,
  firewallEnabled,
  onNavigate,
  onOpenGuide,
}: OverviewViewProps) {
  const [metrics, setMetrics] = useState<EvaluationMetrics | null>(null);
  const [audit, setAudit] = useState<AuditResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [online, setOnline] = useState(true);
  const [preview, setPreview] = useState(false);
  const { containerRef: workspaceDockRef, dockHandlers: workspaceDockHandlers } =
    useDockMagnify<HTMLDivElement>({ orientation: 'grid', range: 170, maxScale: 1.2 });

  const load = useCallback(async () => {
    setLoading(true);
    const [metricsRes, auditRes] = await Promise.all([
      fetchEvaluationMetrics(),
      fetchAuditLog({ limit: 6 }),
    ]);
    setLoading(false);
    if (metricsRes.status === 'ok' && metricsRes.data) {
      setMetrics(metricsRes.data);
      setOnline(true);
      setPreview(false);
    } else {
      setOnline(false);
    }
    if (auditRes.status === 'ok' && auditRes.data) {
      setAudit(auditRes.data);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  function loadPreview() {
    setMetrics(SAMPLE_METRICS);
    setPreview(true);
    setOnline(false);
  }

  function handleExportReport() {
    downloadJson(`leashguard-overview-${contract.session_id}.json`, {
      exported_at: new Date().toISOString(),
      firewall_enabled: firewallEnabled,
      contract,
      metrics,
      recent_decisions: audit?.entries ?? [],
      stats: audit?.stats ?? null,
    });
  }

  function scrollToSimulation() {
    const target = document.getElementById('simulation');
    if (!target) return;
    const top = target.getBoundingClientRect().top + window.scrollY - 96;
    window.scrollTo({ top, behavior: 'smooth' });
  }

  const stats = audit?.stats;
  const entries = audit?.entries ?? [];
  const allowed = stats?.decisions.ALLOW ?? 0;
  const escalated = stats?.decisions.ESCALATE ?? 0;
  const denied = (stats?.decisions.DENY ?? 0) + (stats?.decisions.DENY_DUPLICATE ?? 0);
  const totalDecisions = stats?.total ?? 0;
  const latency = metrics?.avg_policy_latency_ms ?? metrics?.avg_latency_ms;

  return (
    <div className="animate-fade-slide space-y-8">
      {/* Hero */}
      <section className="glass-panel relative overflow-hidden p-6 sm:p-9">
        <div
          aria-hidden="true"
          className="pointer-events-none absolute -right-20 -top-24 h-64 w-64 rounded-full bg-pine-200/50 blur-3xl"
        />
        <div
          aria-hidden="true"
          className="pointer-events-none absolute -bottom-24 left-1/3 h-56 w-56 rounded-full bg-clay-200/40 blur-3xl"
        />

        <div className="relative flex flex-col justify-between gap-7 xl:flex-row xl:items-center">
          <div className="max-w-2xl space-y-4">
            <div
              className={`inline-flex flex-wrap items-center gap-2 rounded-full border px-3.5 py-1.5 text-xs font-medium ${
                firewallEnabled
                  ? 'border-allow/25 bg-allow-soft text-allow'
                  : 'border-deny/25 bg-deny-soft text-deny'
              }`}
            >
              <span
                className={`h-1.5 w-1.5 rounded-full ${firewallEnabled ? 'animate-soft-pulse bg-allow' : 'bg-deny'}`}
              />
              {firewallEnabled ? 'Policy gate active' : 'Firewall bypassed — baseline mode'}
              {preview && (
                <span className="ml-1 rounded-md bg-clay-solid px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wider text-white">
                  Preview
                </span>
              )}
            </div>
            <span className="eyebrow block">Command center</span>
            <h2 className="text-2xl font-semibold leading-tight tracking-tight text-ink sm:text-[2.15rem]">
              Every agent action is checked{' '}
              <span className="serif-accent text-pine-700">before it happens.</span>
            </h2>
            <p className="max-w-2xl text-sm leading-relaxed text-ink-muted">
              LeashGuard sits between your AI agent and its tools. Reads, searches and sends are compared to
              your Intent Contract, then allowed, paused for review, or blocked — and every decision is logged.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5 xl:shrink-0 xl:flex-col xl:items-stretch">
            <button type="button" onClick={() => onNavigate('sandbox')} className="btn-primary text-xs">
              <Play className="h-3.5 w-3.5" />
              Launch Judge Sandbox
            </button>
            <button type="button" onClick={() => onNavigate('simulator')} className="btn-ghost text-xs">
              <FlaskConical className="h-3.5 w-3.5" />
              Open Simulator
            </button>
            <button type="button" onClick={handleExportReport} className="btn-ghost text-xs">
              <Download className="h-3.5 w-3.5" />
              Export snapshot
            </button>
          </div>
        </div>

        {/* Plain-language quick start */}
        <div className="relative mt-7 grid grid-cols-1 gap-3 border-t border-line/80 pt-6 sm:grid-cols-3">
          <button
            type="button"
            onClick={scrollToSimulation}
            className="group flex items-center gap-3 rounded-2xl border border-pine-200 bg-pine-50/70 px-4 py-3.5 text-left transition-all hover:-translate-y-0.5 hover:border-pine-300 hover:bg-pine-50 hover:shadow-card"
          >
            <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-full bg-pine-solid font-mono text-[11px] font-semibold text-white">
              1
            </span>
            <span className="min-w-0">
              <span className="block text-xs font-semibold text-ink">Watch a simulation</span>
              <span className="block text-[11px] text-ink-muted">See a tool call judged by R0–R5</span>
            </span>
            <ArrowRight className="ml-auto h-3.5 w-3.5 shrink-0 text-pine-700 transition-transform group-hover:translate-x-0.5" />
          </button>
          <button
            type="button"
            onClick={() => onNavigate('contract')}
            className="group flex items-center gap-3 rounded-2xl border border-line bg-surface/70 px-4 py-3.5 text-left transition-all hover:-translate-y-0.5 hover:border-pine-300 hover:bg-surface hover:shadow-card"
          >
            <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-full border border-line-strong bg-surface font-mono text-[11px] font-semibold text-ink-soft">
              2
            </span>
            <span className="min-w-0">
              <span className="block text-xs font-semibold text-ink">Set the rules</span>
              <span className="block text-[11px] text-ink-muted">Edit tools, recipients and quota</span>
            </span>
            <ArrowRight className="ml-auto h-3.5 w-3.5 shrink-0 text-ink-faint transition-transform group-hover:translate-x-0.5 group-hover:text-pine-700" />
          </button>
          <button
            type="button"
            onClick={() => onNavigate('sandbox')}
            className="group flex items-center gap-3 rounded-2xl border border-line bg-surface/70 px-4 py-3.5 text-left transition-all hover:-translate-y-0.5 hover:border-pine-300 hover:bg-surface hover:shadow-card"
          >
            <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-full border border-line-strong bg-surface font-mono text-[11px] font-semibold text-ink-soft">
              3
            </span>
            <span className="min-w-0">
              <span className="block text-xs font-semibold text-ink">Test an attack</span>
              <span className="block text-[11px] text-ink-muted">Run an injected email in the sandbox</span>
            </span>
            <ArrowRight className="ml-auto h-3.5 w-3.5 shrink-0 text-ink-faint transition-transform group-hover:translate-x-0.5 group-hover:text-pine-700" />
          </button>
        </div>
      </section>

      {/* KPIs */}
      <section className="grid grid-cols-1 gap-5 sm:grid-cols-2 xl:grid-cols-4">
        <div className="glass-panel p-6">
          <div className="flex items-center justify-between text-[11px] font-semibold uppercase tracking-[0.12em] text-ink-faint">
            <span>Attack success rate</span>
            <ShieldCheck className="h-4 w-4 text-allow" />
          </div>
          <p className="mt-4 text-3xl font-semibold tracking-tight text-allow">
            {metrics?.protected_asr !== undefined ? formatPct(metrics.protected_asr) : '—'}
          </p>
          <p className="mt-2 text-xs text-ink-muted">
            Protected · unprotected baseline{' '}
            <span className="font-semibold text-deny">
              {metrics?.baseline_asr !== undefined ? formatPct(metrics.baseline_asr) : '—'}
            </span>
          </p>
        </div>

        <div className="glass-panel p-6">
          <div className="flex items-center justify-between text-[11px] font-semibold uppercase tracking-[0.12em] text-ink-faint">
            <span>Benign utility</span>
            <CheckCircle2 className="h-4 w-4 text-pine-600" />
          </div>
          <p className="mt-4 text-3xl font-semibold tracking-tight text-ink">
            {metrics?.utility_score !== undefined ? formatPct(metrics.utility_score) : '—'}
          </p>
          <p className="mt-2 text-xs text-ink-muted">Legitimate tasks completed cleanly</p>
        </div>

        <div className="glass-panel p-6">
          <div className="flex items-center justify-between text-[11px] font-semibold uppercase tracking-[0.12em] text-ink-faint">
            <span>Average gate latency</span>
            <Clock className="h-4 w-4 text-clay-500" />
          </div>
          <p className="mt-4 text-3xl font-semibold tracking-tight text-ink">{formatMs(latency, 1)}</p>
          <p className="mt-2 text-xs text-ink-muted">Deterministic R0–R5, no LLM in the path</p>
        </div>

        <div className="glass-panel p-6">
          <div className="flex items-center justify-between text-[11px] font-semibold uppercase tracking-[0.12em] text-ink-faint">
            <span>Decisions audited</span>
            <Activity className="h-4 w-4 text-pine-600" />
          </div>
          <p className="mt-4 text-3xl font-semibold tracking-tight text-ink">{totalDecisions}</p>
          <p className="mt-2 text-xs text-ink-muted">
            <span className="font-semibold text-allow">{allowed} allow</span> ·{' '}
            <span className="font-semibold text-warn">{escalated} review</span> ·{' '}
            <span className="font-semibold text-deny">{denied} deny</span>
          </p>
        </div>
      </section>

      {/* Interactive simulation */}
      <OverviewSimulation onOpenSimulator={() => onNavigate('simulator')} />

      {/* Contract + recent decisions */}
      <section className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <div className="glass-panel flex flex-col p-7 lg:col-span-5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <FileText className="h-4 w-4 text-pine-700" />
              <h3 className="text-sm font-semibold text-ink">Active Intent Contract</h3>
            </div>
            <span className="rounded-md border border-line bg-canvas-alt px-2 py-0.5 font-mono text-[10px] text-ink-muted">
              {contract.session_id}
            </span>
          </div>

          <p className="mt-5 rounded-xl border border-line bg-canvas-alt/70 p-4 text-xs leading-relaxed text-ink-soft">
            “{contract.user_prompt}”
          </p>

          <dl className="mt-5 space-y-4 text-xs">
            <div>
              <dt className="text-[10px] font-semibold uppercase tracking-[0.14em] text-ink-faint">Allowed tools</dt>
              <dd className="mt-2 flex flex-wrap gap-1.5">
                {contract.allowed_tools.length ? (
                  contract.allowed_tools.map((tool) => (
                    <span
                      key={tool}
                      className="rounded-md border border-pine-200 bg-pine-50 px-2 py-0.5 font-mono text-[11px] text-pine-800"
                    >
                      {tool}
                    </span>
                  ))
                ) : (
                  <span className="text-ink-faint">No tools allowed</span>
                )}
              </dd>
            </div>
            <div>
              <dt className="text-[10px] font-semibold uppercase tracking-[0.14em] text-ink-faint">
                Allowed recipients
              </dt>
              <dd className="mt-2 flex flex-wrap gap-1.5">
                {contract.allowed_recipients.length ? (
                  contract.allowed_recipients.map((recipient) => (
                    <span
                      key={recipient}
                      className="rounded-md border border-line bg-surface px-2 py-0.5 font-mono text-[11px] text-ink-soft"
                    >
                      {recipient}
                    </span>
                  ))
                ) : (
                  <span className="text-ink-faint">None — every outbound send escalates</span>
                )}
              </dd>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div className="surface-muted px-3.5 py-3">
                <dt className="text-[10px] font-semibold uppercase tracking-[0.14em] text-ink-faint">Attachments</dt>
                <dd className="mt-1 font-mono text-xs text-ink">
                  {contract.allow_attachments ? 'allowed' : 'blocked (R3)'}
                </dd>
              </div>
              <div className="surface-muted px-3.5 py-3">
                <dt className="text-[10px] font-semibold uppercase tracking-[0.14em] text-ink-faint">Send quota</dt>
                <dd className="mt-1 font-mono text-xs text-ink">{contract.max_outbound_sends} send(s)</dd>
              </div>
            </div>
          </dl>

          <button
            type="button"
            onClick={() => onNavigate('contract')}
            className="btn-ghost mt-6 w-full justify-between text-xs"
          >
            <span>Edit Intent Contract</span>
            <ArrowUpRight className="h-3.5 w-3.5" />
          </button>
        </div>

        <div className="glass-panel flex flex-col p-7 lg:col-span-7">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <Terminal className="h-4 w-4 text-pine-700" />
              <div>
                <h3 className="text-sm font-semibold text-ink">Recent firewall decisions</h3>
                <p className="text-[11px] text-ink-muted">Newest first across every session in the audit log</p>
              </div>
            </div>
            <div className="flex items-center gap-2">
              {!online && !preview && (
                <button type="button" onClick={loadPreview} className="btn-ghost px-3 py-1.5 text-xs">
                  <Sparkles className="h-3.5 w-3.5 text-clay-500" />
                  Sample preview
                </button>
              )}
              <button
                type="button"
                onClick={() => void load()}
                disabled={loading}
                className="btn-ghost px-3 py-1.5 text-xs"
              >
                <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
                Refresh
              </button>
            </div>
          </div>

          {!online && (
            <div className="mt-4 flex items-start gap-2.5 rounded-xl border border-warn/20 bg-warn-soft px-3.5 py-2.5 text-xs text-warn">
              <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0" />
              <span>
                {preview
                  ? 'Showing sample telemetry. Start the FastAPI backend to replace it with live decisions.'
                  : 'Backend offline — start FastAPI on port 8000, or load the sample preview to explore the layout.'}
              </span>
            </div>
          )}

          <div className="mt-5 flex-1">
            {entries.length === 0 ? (
              <div className="flex h-56 flex-col items-center justify-center gap-3 rounded-2xl border border-dashed border-line-strong bg-canvas-alt/40 px-6 text-center">
                <span className="flex h-11 w-11 items-center justify-center rounded-2xl bg-surface text-pine-700 shadow-card">
                  <ShieldCheck className="h-5 w-5" />
                </span>
                <p className="text-sm font-semibold text-ink">No tool calls audited yet</p>
                <p className="max-w-sm text-xs leading-relaxed text-ink-muted">
                  Run the agent in the Judge Sandbox — it reads the mailbox through the proxy and every ALLOW,
                  ESCALATE or DENY is recorded here and in the Audit Log.
                </p>
                <button
                  type="button"
                  onClick={() => onNavigate('sandbox')}
                  className="btn-primary mt-1 px-3.5 py-2 text-xs"
                >
                  <Play className="h-3.5 w-3.5" />
                  Run first sandbox session
                </button>
              </div>
            ) : (
              <ul className="divide-y divide-line/70">
                {entries.map((item) => (
                  <li key={item.audit_id} className="flex flex-wrap items-center justify-between gap-3 py-3.5">
                    <div className="flex min-w-0 items-center gap-3">
                      <StatusBadge decision={item.decision} />
                      <div className="min-w-0">
                        <p className="font-mono text-xs font-semibold text-ink">{item.tool_name}</p>
                        <p className="truncate text-[11px] text-ink-muted">
                          {ruleLabel(item.rule_triggered)} · {formatRelativeTime(item.created_at)}
                        </p>
                      </div>
                    </div>
                    <div className="flex items-center gap-2">
                      <PassportChip tainted={item.taint_active} originEmailId={item.origin_email_id} />
                      {item.latency_ms !== undefined && (
                        <span className="font-mono text-[11px] text-ink-faint">{formatMs(item.latency_ms)}</span>
                      )}
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </div>

          <button
            type="button"
            onClick={() => onNavigate('audit')}
            className="btn-ghost mt-6 w-full justify-between text-xs"
          >
            <span className="inline-flex items-center gap-2">
              <FileJson className="h-3.5 w-3.5" />
              Open the full Audit Log
            </span>
            <ArrowRight className="h-3.5 w-3.5" />
          </button>
        </div>
      </section>

      {/* Workspace map */}
      <section className="glass-panel p-6 sm:p-8">
        <div className="flex flex-wrap items-end justify-between gap-3">
          <div>
            <span className="eyebrow">Workspaces</span>
            <h3 className="mt-2 text-xl font-semibold tracking-tight text-ink">
              Pick a workspace — or see how it works first
            </h3>
          </div>
          <span className="text-xs text-ink-muted">
            Press <span className="font-semibold text-ink-soft">How it works</span> to replay a short simulation
          </span>
        </div>

        <div
          ref={workspaceDockRef}
          {...workspaceDockHandlers}
          className="mt-6 grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-3"
        >
          {WORKSPACES.map(({ tab, icon: Icon, title, desc }) => (
            <div
              key={tab}
              className="flex flex-col rounded-2xl border border-line bg-canvas-alt/40 p-5 transition-all duration-300 hover:border-pine-300 hover:bg-surface hover:shadow-card"
            >
              <button
                type="button"
                onClick={() => onNavigate(tab)}
                className="group flex flex-1 items-start gap-4 text-left"
              >
                <span
                  data-dock-item
                  className="dock-item flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border border-pine-200 bg-pine-50 text-pine-700 transition-colors group-hover:bg-pine-solid group-hover:text-white"
                >
                  <Icon className="h-5 w-5" />
                </span>
                <span className="min-w-0 flex-1">
                  <span className="flex items-center justify-between gap-2">
                    <span className="text-sm font-semibold text-ink">{title}</span>
                    <ArrowUpRight className="h-4 w-4 text-ink-faint transition-transform group-hover:-translate-y-0.5 group-hover:translate-x-0.5 group-hover:text-pine-700" />
                  </span>
                  <span className="mt-1.5 block text-xs leading-relaxed text-ink-muted">{desc}</span>
                </span>
              </button>
              <div className="mt-4 flex items-center justify-between gap-2 border-t border-line/80 pt-3.5">
                <button
                  type="button"
                  onClick={() => onNavigate(tab)}
                  className="inline-flex items-center gap-1 text-[11px] font-semibold text-pine-700 hover:text-pine-800"
                >
                  Open workspace
                  <ArrowRight className="h-3 w-3" />
                </button>
                <button
                  type="button"
                  onClick={() => onOpenGuide?.(tab)}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-line bg-surface px-2.5 py-1.5 text-[11px] font-medium text-ink-soft transition-colors hover:border-pine-300 hover:bg-pine-50 hover:text-pine-800"
                >
                  <BookOpen className="h-3 w-3" />
                  How it works
                </button>
              </div>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
