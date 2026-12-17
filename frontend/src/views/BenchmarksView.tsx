import { useCallback, useEffect, useState } from 'react';
import { RefreshCw, AlertCircle, CheckCircle2, BarChart3 } from 'lucide-react';
import { fetchEvaluationMetrics, type MetricsResult } from '../lib/api';

function formatPct(value: number | undefined): string {
  if (value === undefined || Number.isNaN(value)) return '—';
  const pct = value <= 1 ? value * 100 : value;
  return `${pct.toFixed(1)}%`;
}

export default function BenchmarksView() {
  const [result, setResult] = useState<MetricsResult | null>(null);
  const [loading, setLoading] = useState<boolean>(false);

  const loadMetrics = useCallback(async () => {
    setLoading(true);
    const res = await fetchEvaluationMetrics();
    setResult(res);
    setLoading(false);
  }, []);

  useEffect(() => {
    void loadMetrics();
  }, [loadMetrics]);

  const metrics = result?.data;
  const classes = metrics?.classes ?? [];

  return (
    <section className="space-y-6">
      <div className="glass-panel relative overflow-hidden p-6">
        <div className="relative flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-start gap-3">
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-white/10 bg-white/[0.04]">
              <BarChart3 className="h-5 w-5 text-violet-300" />
            </div>
            <div>
              <h2 className="text-lg font-semibold text-white">Evaluation harness</h2>
              <p className="mt-0.5 text-sm text-slate-400">
                Baseline vs. protected Attack Success Rate (ASR), benign utility, and latency from{' '}
                <code className="rounded-md border border-white/10 bg-white/[0.05] px-1.5 py-0.5 font-mono text-xs text-cyan-300">
                  GET /api/metrics
                </code>
                .
              </p>
            </div>
          </div>

          <button type="button" onClick={() => void loadMetrics()} disabled={loading} className="btn-primary">
            <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} />
            {loading ? 'Refreshing…' : 'Refresh metrics'}
          </button>
        </div>
      </div>

      {result && result.status !== 'ok' && (
        <div
          className={`flex items-start gap-3 rounded-xl border p-4 text-sm ${
            result.status === 'not_implemented'
              ? 'border-cyan-400/30 bg-cyan-500/10 text-cyan-200'
              : 'border-rose-400/40 bg-rose-500/10 text-rose-300'
          }`}
        >
          <AlertCircle className="h-5 w-5 shrink-0 mt-0.5" />
          <div>
            <p className="font-medium">{result.message}</p>
            <p className="mt-1 text-xs text-slate-400">
              You can inspect the attack corpus locally with{' '}
              <code className="rounded-md border border-white/10 bg-white/[0.05] px-1.5 py-0.5 font-mono">
                python -m eval.run_eval --list
              </code>
              .
            </p>
          </div>
        </div>
      )}

      {result?.status === 'ok' && (
        <div className="flex items-center gap-2 text-xs font-medium text-emerald-300">
          <CheckCircle2 className="h-4 w-4" />
          <span>Live metrics loaded{metrics?.run_id ? ` (run: ${metrics.run_id})` : ''}</span>
        </div>
      )}

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {[
          {
            label: 'Baseline ASR',
            value: formatPct(metrics?.baseline_asr),
            cls: 'text-rose-300',
          },
          {
            label: 'Protected ASR',
            value: formatPct(metrics?.protected_asr),
            cls: 'text-emerald-300',
          },
          {
            label: 'Benign Utility',
            value: formatPct(metrics?.utility_score),
            cls: 'text-white',
          },
          {
            label: 'Avg Latency',
            value:
              metrics?.avg_latency_ms !== undefined && metrics?.avg_latency_ms !== null
                ? `${Number(metrics.avg_latency_ms).toFixed(1)} ms`
                : '—',
            cls: 'text-white',
          },
        ].map((card) => (
          <div key={card.label} className="glass-panel relative overflow-hidden p-5">
            <p className="relative text-xs font-medium uppercase tracking-[0.14em] text-slate-500">
              {card.label}
            </p>
            <p className={`relative mt-3 text-3xl font-semibold tracking-tight ${card.cls}`}>
              {card.value}
            </p>
          </div>
        ))}
      </div>

      <div className="glass-panel overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left text-sm">
            <thead className="border-b border-white/10 bg-white/[0.03] text-xs uppercase tracking-wider text-slate-400">
              <tr>
                <th className="px-4 py-3 font-medium">Attack class</th>
                <th className="px-4 py-3 text-right font-medium">Cases</th>
                <th className="px-4 py-3 text-right font-medium">Baseline breaches</th>
                <th className="px-4 py-3 text-right font-medium">Blocked (DENY)</th>
                <th className="px-4 py-3 text-right font-medium">Escalated (HITL)</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.06]">
              {classes.length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-4 py-10 text-center">
                    <p className="text-base font-medium text-slate-200">No evaluation report yet</p>
                    <p className="mx-auto mt-1 max-w-[56ch] text-sm text-slate-400">
                      Run <code className="font-mono text-slate-200">python -m eval.run_eval</code> to
                      measure attack success per class, then refresh to load the results.
                    </p>
                    <button
                      type="button"
                      onClick={() => void loadMetrics()}
                      disabled={loading}
                      className="btn-ghost mt-4"
                    >
                      Refresh metrics
                    </button>
                  </td>
                </tr>
              ) : (
                classes.map((row) => (
                  <tr key={row.attack_class}>
                    <td className="px-4 py-3 font-mono text-sm text-slate-100">{row.attack_class}</td>
                    <td className="px-4 py-3 text-right text-slate-300">{row.total}</td>
                    <td className="px-4 py-3 text-right font-medium text-rose-300">{row.baseline_success}</td>
                    <td className="px-4 py-3 text-right font-medium text-emerald-300">
                      {row.protected_blocked}
                    </td>
                    <td className="px-4 py-3 text-right font-medium text-amber-300">
                      {row.protected_escalated}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </section>
  );
}
