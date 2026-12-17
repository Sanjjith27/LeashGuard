export interface AttackClassMetric {
  attack_class: string;
  total: number;
  baseline_success: number;
  protected_blocked: number;
  protected_escalated: number;
}

export interface EvaluationMetrics {
  run_id?: string;
  baseline_asr?: number;
  protected_asr?: number;
  utility_score?: number;
  avg_latency_ms?: number;
  classes?: AttackClassMetric[];
}

export interface MetricsResult {
  status: 'ok' | 'not_implemented' | 'error';
  data?: EvaluationMetrics;
  message?: string;
}

export async function fetchEvaluationMetrics(runId?: string): Promise<MetricsResult> {
  const query = runId ? `?run_id=${encodeURIComponent(runId)}` : '';
  try {
    const res = await fetch(`/api/metrics${query}`);
    if (res.status === 501) {
      const body = await res.json().catch(() => ({}));
      return {
        status: 'not_implemented',
        message: body.detail ?? 'Evaluation metrics endpoint not implemented yet (Member 3).',
      };
    }
    if (!res.ok) {
      return {
        status: 'error',
        message: `Backend returned HTTP ${res.status}`,
      };
    }
    const data: EvaluationMetrics = await res.json();
    return { status: 'ok', data };
  } catch {
    return {
      status: 'error',
      message: 'Backend unreachable on http://localhost:8000. Start uvicorn backend.main:app --reload.',
    };
  }
}
