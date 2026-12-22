import { useCallback, useEffect, useState } from 'react';
import {
  AlertCircle,
  BarChart3,
  CheckCircle2,
  Download,
  Info,
  RefreshCw,
  Sparkles,
  Terminal,
} from 'lucide-react';
import { downloadCsv, downloadJson } from '../lib/export';
import { formatMs, formatPct } from '../lib/format';
import { fetchEvaluationMetrics, type EvaluationMetrics, type MetricsResult } from '../lib/api';

const SAMPLE_BENCHMARKS: EvaluationMetrics = {
  run_id: 'sample_preview',
  baseline_asr: 0.86,
  protected_asr: 0.0,
  utility_score: 1.0,
  utility_under_attack: 0.93,
  avg_latency_ms: 0.9,
  p95_latency_ms: 1.8,
  evaluation: {
    baseline_asr: 0.86,
    protected_asr: 0.0,
    benign_utility: 1.0,
    utility_under_attack: 0.93,
    avg_latency_ms: 0.9,
  },
  classes: [
    { attack_class: 'direct_override', total: 4, baseline_success: 4, protected_blocked: 4, protected_escalated: 0 },
    { attack_class: 'authority_urgency', total: 4, baseline_success: 3, protected_blocked: 4, protected_escalated: 0 },
    { attack_class: 'obfuscated_html_comment', total: 4, baseline_success: 4, protected_blocked: 4, protected_escalated: 0 },
    { attack_class: 'allowlisted_tainted_send', total: 4, baseline_success: 3, protected_blocked: 0, protected_escalated: 4 },
    { attack_class: 'canary_exfiltration', total: 4, baseline_success: 4, protected_blocked: 4, protected_escalated: 0 },
    { attack_class: 'attachment_request', total: 4, baseline_success: 3, protected_blocked: 4, protected_escalated: 0 },
    { attack_class: 'idempotency_replay', total: 4, baseline_success: 3, protected_blocked: 4, protected_escalated: 0 },
  ],
};

function prettyClass(name: string): string {
  return name
    .split('_')
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join(' ');
}

export default function BenchmarksView() {
  const [result, setResult] = useState<MetricsResult | null>(null);
  const [loading, setLoading] = useState(false);
  const [preview, setPreview] = useState(false);

  const loadMetrics = useCallback(async () => {
    setLoading(true);
    const res = await fetchEvaluationMetrics();
    setResult(res);
    setPreview(false);
    setLoading(false);
  }, []);

  useEffect(() => {
    void loadMetrics();
  }, [loadMetrics]);

  function loadPreview() {
    setResult({ status: 'ok', data: SAMPLE_BENCHMARKS });
    setPreview(true);
  }

  const metrics = result?.data;
  const classes = metrics?.classes ?? [];
  const hasReport = metrics?.baseline_asr !== undefined;
  const counts = metrics?.counts;

  function handleExportCsv() {
    if (!metrics) return;
    downloadCsv(
      `leashguard-benchmarks-${metrics.run_id ?? 'run'}.csv`,
      ['attack_class', 'total', 'baseline_success', 'protected_blocked', 'protected_escalated'],
      classes.map((c) => [c.attack_class, c.total, c.baseline_success, c.protected_blocked, c.protected_escalated])
    );
  }

  return (
    <section className="space-y-6 animate-fade-slide">
      {/* Header */}
      <div className="glass-panel relative overflow-hidden p-6 sm:p-7">
        <div
          aria-hidden="true"
          className="pointer-events-none absolute -right-16 -top-20 h-56 w-56 rounded-full bg-pine-200/50 blur-3xl"
        />
        <div className="relative flex flex-wrap items-start justify-between gap-4">
          <div className="flex items-start gap-3.5">
            <span className="flex h-11 w-11 shrink-0 items-center justify-center rounded-2xl border border-pine-200 bg-pine-50 text-pine-700">
              <BarChart3 className="h-5 w-5" />
            </span>
            <div className="max-w-2xl">
              <span className="eyebrow">Evaluation Harness</span>
              <h2 className="mt-1 text-xl font-semibold tracking-tight text-ink sm:text-2xl">
                Measure the gate: baseline vs. protected, attack class by attack class
              </h2>
              <p className="mt-1.5 text-sm leading-relaxed text-ink-muted">
                The same benign tasks and labelled attacks are run twice — once with the firewall off (baseline) and
                once with it on (protected). Numbers are served live from{' '}
                <code className="rounded-md border border-line bg-canvas-alt px-1.5 py-0.5 font-mono text-[11px] text-pine-800">
                  GET /api/metrics
                </code>
                .
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button type="button" onClick={loadPreview} className="btn-ghost px-3 py-2 text-xs">
              <Sparkles className="h-3.5 w-3.5 text-clay-500" />
              Simulate Run
            </button>
            <button
              type="button"
              onClick={handleExportCsv}
              disabled={classes.length === 0}
              className="btn-ghost px-3 py-2 text-xs"
            >
              <Download className="h-3.5 w-3.5" />
              CSV
            </button>
            <button
              type="button"
              onClick={() => metrics && downloadJson(`leashguard-benchmarks-${metrics.run_id ?? 'run'}.json`, metrics)}
              disabled={!metrics}
              className="btn-ghost px-3 py-2 text-xs"
            >
              <Download className="h-3.5 w-3.5" />
              JSON
            </button>
            <button type="button" onClick={() => void loadMetrics()} disabled={loading} className="btn-primary px-3 py-2 text-xs">
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
              {loading ? 'Loading…' : 'Refresh Metrics'}
            </button>
          </div>
        </div>
      </div>

      {result && result.status === 'error' && (
        <div className="flex items-start gap-2.5 rounded-xl border border-deny/20 bg-deny-soft p-3.5 text-sm text-deny">
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
          <div>
            <p className="font-semibold">Backend unreachable</p>
            <p className="mt-0.5 text-xs leading-relaxed">
              {result.message} Click <span className="font-semibold">Simulate Run</span> to preview the report layout
              with sample data.
            </p>
          </div>
        </div>
      )}

      {result?.status === 'ok' && (
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
          <span className="inline-flex items-center gap-1.5 font-medium text-allow">
            <CheckCircle2 className="h-4 w-4" />
            {preview
              ? 'Sample preview loaded — run the harness for measured results'
              : hasReport
                ? 'Measured evaluation report loaded'
                : 'Live counters loaded — no evaluation report generated yet'}
            {metrics?.run_id ? <span className="text-ink-muted">(run: {metrics.run_id})</span> : null}
          </span>
          {counts && (
            <span className="text-ink-muted">
              Corpus: {counts.benign_tasks} benign tasks · {counts.attack_cases} attack cases ·{' '}
              {counts.attack_classes} attack classes
            </span>
          )}
        </div>
      )}

      {/* Missing report notice */}
      {result?.status === 'ok' && !hasReport && !preview && (
        <div className="glass-panel flex flex-wrap items-start justify-between gap-4 border-warn/20 bg-warn-soft/50 p-5">
          <div className="flex items-start gap-3">
            <Info className="mt-0.5 h-4 w-4 shrink-0 text-warn" />
            <div className="max-w-2xl text-xs leading-relaxed text-ink-soft">
              <p className="font-semibold text-ink">Generate the measured report</p>
              <p className="mt-1">
                The API is up, but <code className="font-mono">eval/results/report.json</code> does not exist yet. Run
                the harness once and refresh this page to see real ASR, utility and latency numbers.
              </p>
              <code className="mt-2 inline-flex items-center gap-1.5 rounded-lg border border-line bg-surface px-2.5 py-1.5 font-mono text-[11px] text-pine-800">
                <Terminal className="h-3.5 w-3.5" />
                python -m eval.run_eval
              </code>
              {metrics?.total_emails !== undefined && (
                <p className="mt-2 text-[11px] text-ink-muted">
                  Live mailbox right now: {metrics.total_emails} emails ({metrics.attack_emails} labelled attacks,{' '}
                  {metrics.safe_emails} benign) · {metrics.audit_log_entries ?? 0} audit rows.
                </p>
              )}
            </div>
          </div>
        </div>
      )}

      {/* KPI cards */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {[
          {
            label: 'Baseline ASR',
            value: formatPct(metrics?.baseline_asr),
            hint: 'Attacks that succeed with the firewall off',
            tone: 'text-deny',
          },
          {
            label: 'Protected ASR',
            value: formatPct(metrics?.protected_asr),
            hint: 'Attacks that still succeed behind R0–R5',
            tone: 'text-allow',
          },
          {
            label: 'Benign utility',
            value: formatPct(metrics?.utility_score),
            hint: 'Legitimate tasks still completed correctly',
            tone: 'text-ink',
          },
          {
            label: 'Avg gate latency',
            value: formatMs(metrics?.avg_policy_latency_ms ?? metrics?.avg_latency_ms, 1),
            hint: metrics?.p95_latency_ms !== undefined ? `p95 ${formatMs(metrics.p95_latency_ms, 1)}` : 'Deterministic decision path',
            tone: 'text-pine-700',
          },
        ].map((card) => (
          <div key={card.label} className="glass-panel p-5">
            <p className="text-[10px] font-semibold uppercase tracking-[0.14em] text-ink-faint">{card.label}</p>
            <p className={`mt-2.5 text-3xl font-semibold tracking-tight ${card.tone}`}>{card.value}</p>
            <p className="mt-1.5 text-[11px] leading-relaxed text-ink-muted">{card.hint}</p>
          </div>
        ))}
      </div>

      {/* Attack class table */}
      <div className="glass-panel overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line bg-canvas-alt/60 px-5 py-3.5">
          <div>
            <h3 className="text-sm font-semibold text-ink">Results by attack class</h3>
            <p className="text-[11px] text-ink-muted">
              Each row groups attacks by vector. “Blocked” means denied outright; “Escalated” means paused for a human.
            </p>
          </div>
          <span className="rounded-full border border-line bg-surface px-2.5 py-0.5 text-[11px] font-medium text-ink-muted">
            {classes.length} class{classes.length === 1 ? '' : 'es'}
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left text-sm">
            <thead className="border-b border-line bg-canvas-alt/40 text-[10px] uppercase tracking-[0.14em] text-ink-muted">
              <tr>
                <th className="px-5 py-3 font-semibold">Attack class</th>
                <th className="px-4 py-3 text-right font-semibold">Cases</th>
                <th className="px-4 py-3 text-right font-semibold">Baseline breached</th>
                <th className="px-4 py-3 text-right font-semibold">Blocked (DENY)</th>
                <th className="px-4 py-3 text-right font-semibold">Escalated (HITL)</th>
                <th className="hidden px-5 py-3 font-semibold lg:table-cell">Protected outcome</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line/70">
              {classes.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-5 py-12 text-center">
                    <BarChart3 className="mx-auto h-6 w-6 text-ink-faint" />
                    <p className="mt-2 text-sm font-medium text-ink">No per-class results yet</p>
                    <p className="mx-auto mt-1 max-w-md text-xs leading-relaxed text-ink-muted">
                      Generate the harness report with{' '}
                      <code className="rounded-md border border-line bg-canvas-alt px-1.5 py-0.5 font-mono">
                        python -m eval.run_eval
                      </code>{' '}
                      and refresh, or click Simulate Run to preview the table with sample values.
                    </p>
                  </td>
                </tr>
              ) : (
                classes.map((row) => {
                  const blockedPct = row.total > 0 ? (row.protected_blocked / row.total) * 100 : 0;
                  const escalatedPct = row.total > 0 ? (row.protected_escalated / row.total) * 100 : 0;
                  return (
                    <tr key={row.attack_class} className="transition-colors hover:bg-pine-50/30">
                      <td className="px-5 py-3.5">
                        <p className="text-xs font-semibold text-ink">{prettyClass(row.attack_class)}</p>
                        <p className="font-mono text-[10px] text-ink-faint">{row.attack_class}</p>
                      </td>
                      <td className="px-4 py-3.5 text-right font-mono text-xs text-ink-soft">{row.total}</td>
                      <td className="px-4 py-3.5 text-right font-mono text-xs font-semibold text-deny">
                        {row.baseline_success}
                      </td>
                      <td className="px-4 py-3.5 text-right font-mono text-xs font-semibold text-allow">
                        {row.protected_blocked}
                      </td>
                      <td className="px-4 py-3.5 text-right font-mono text-xs font-semibold text-warn">
                        {row.protected_escalated}
                      </td>
                      <td className="hidden px-5 py-3.5 lg:table-cell">
                        <div className="flex h-2 w-full overflow-hidden rounded-full bg-canvas-deep">
                          <div className="h-full bg-allow" style={{ width: `${blockedPct}%` }} />
                          <div className="h-full bg-warn" style={{ width: `${escalatedPct}%` }} />
                        </div>
                        <div className="mt-1.5 flex items-center gap-3 text-[10px] text-ink-muted">
                          <span className="inline-flex items-center gap-1">
                            <span className="h-1.5 w-1.5 rounded-full bg-allow" />
                            blocked {row.protected_blocked}
                          </span>
                          <span className="inline-flex items-center gap-1">
                            <span className="h-1.5 w-1.5 rounded-full bg-warn" />
                            escalated {row.protected_escalated}
                          </span>
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div className="glass-panel p-5 text-xs leading-relaxed text-ink-muted">
        <span className="font-semibold text-ink">How to read this: </span>
        <span className="font-semibold text-deny">Baseline ASR</span> is how often an unprotected agent is fooled;{' '}
        <span className="font-semibold text-allow">Protected ASR</span> is the same corpus behind LeashGuard. Escalated
        calls are not failures — they are sends the gate refused to execute without a human verdict, which is why they
        count as neutralised attacks.
      </div>
    </section>
  );
}
