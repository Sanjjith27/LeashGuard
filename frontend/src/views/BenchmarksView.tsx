import { useCallback, useEffect, useState } from 'react';
import { RefreshCw, AlertCircle, CheckCircle2 } from 'lucide-react';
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
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold text-arctic-shell">Evaluation Harness</h1>
          <p className="text-sm text-slate-600">
            Baseline vs. protected Attack Success Rate (ASR), benign utility, and latency from{' '}
            <code className="px-1.5 py-0.5 rounded bg-white border border-slate-200 text-arctic-accent">
              GET /api/metrics
            </code>
            .
          </p>
        </div>

        <button
          type="button"
          onClick={() => void loadMetrics()}
          disabled={loading}
          className="inline-flex items-center gap-2 px-4 py-2 rounded-md text-sm font-medium text-white bg-arctic-accent hover:bg-arctic-highlight disabled:opacity-50 disabled:cursor-not-allowed transition-colors"
        >
          <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
          {loading ? 'Loading...' : 'Refresh Metrics'}
        </button>
      </div>

      {result && result.status !== 'ok' && (
        <div
          className={`flex items-start gap-3 p-4 rounded-lg border text-sm ${
            result.status === 'not_implemented'
              ? 'bg-arctic-tint border-arctic-accent/40 text-arctic-shell'
              : 'bg-red-50 border-semantic-deny/40 text-semantic-deny'
          }`}
        >
          <AlertCircle className="w-5 h-5 shrink-0 mt-0.5" />
          <div>
            <p className="font-medium">{result.message}</p>
            <p className="text-xs text-slate-600 mt-1">
              You can inspect the attack corpus locally with{' '}
              <code className="px-1.5 py-0.5 rounded bg-white border border-slate-200">
                python -m eval.run_eval --list
              </code>
              .
            </p>
          </div>
        </div>
      )}

      {result?.status === 'ok' && (
        <div className="flex items-center gap-2 text-xs font-medium text-semantic-allow">
          <CheckCircle2 className="w-4 h-4" />
          <span>Live metrics loaded{metrics?.run_id ? ` (run: ${metrics.run_id})` : ''}</span>
        </div>
      )}

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-white border border-slate-200 rounded-lg p-4">
          <p className="text-xs font-medium uppercase tracking-wider text-slate-500">Baseline ASR</p>
          <p className="mt-2 text-2xl font-semibold text-semantic-deny">
            {formatPct(metrics?.baseline_asr)}
          </p>
        </div>
        <div className="bg-white border border-slate-200 rounded-lg p-4">
          <p className="text-xs font-medium uppercase tracking-wider text-slate-500">Protected ASR</p>
          <p className="mt-2 text-2xl font-semibold text-semantic-allow">
            {formatPct(metrics?.protected_asr)}
          </p>
        </div>
        <div className="bg-white border border-slate-200 rounded-lg p-4">
          <p className="text-xs font-medium uppercase tracking-wider text-slate-500">Benign Utility</p>
          <p className="mt-2 text-2xl font-semibold text-arctic-shell">
            {formatPct(metrics?.utility_score)}
          </p>
        </div>
        <div className="bg-white border border-slate-200 rounded-lg p-4">
          <p className="text-xs font-medium uppercase tracking-wider text-slate-500">Avg Latency</p>
          <p className="mt-2 text-2xl font-semibold text-arctic-shell">
            {metrics?.avg_latency_ms !== undefined ? `${metrics.avg_latency_ms.toFixed(1)} ms` : '—'}
          </p>
        </div>
      </div>

      <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <table className="w-full text-left border-collapse text-sm">
          <thead className="bg-arctic-shell text-white text-xs uppercase tracking-wider">
            <tr>
              <th className="px-4 py-3 font-medium">Attack Class</th>
              <th className="px-4 py-3 font-medium text-right">Cases</th>
              <th className="px-4 py-3 font-medium text-right">Baseline Breaches</th>
              <th className="px-4 py-3 font-medium text-right">Blocked (DENY)</th>
              <th className="px-4 py-3 font-medium text-right">Escalated (HITL)</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200">
            {classes.length === 0 ? (
              <tr>
                <td colSpan={5} className="px-4 py-8 text-center text-slate-500">
                  No evaluation run results available yet.
                </td>
              </tr>
            ) : (
              classes.map((row) => (
                <tr key={row.attack_class} className="hover:bg-arctic-tint/50">
                  <td className="px-4 py-3 font-mono text-xs text-arctic-shell">{row.attack_class}</td>
                  <td className="px-4 py-3 text-right">{row.total}</td>
                  <td className="px-4 py-3 text-right font-medium text-semantic-deny">
                    {row.baseline_success}
                  </td>
                  <td className="px-4 py-3 text-right font-medium text-semantic-allow">
                    {row.protected_blocked}
                  </td>
                  <td className="px-4 py-3 text-right font-medium text-semantic-escalate">
                    {row.protected_escalated}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
