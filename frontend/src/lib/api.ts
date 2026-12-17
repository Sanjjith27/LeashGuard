export type Decision = 'ALLOW' | 'ESCALATE' | 'DENY' | 'DENY_DUPLICATE';

export interface IntentContract {
  session_id: string;
  user_prompt: string;
  allowed_tools: string[];
  allowed_recipients: string[];
  allow_attachments: boolean;
  max_outbound_sends: number;
  created_at: string;
}

export interface ToolCallAudit {
  audit_id: string;
  session_id: string;
  idempotency_key: string;
  tool_name: string;
  arguments: Record<string, unknown>;
  taint_active: boolean;
  decision: Decision;
  rule_triggered: string;
  origin_email_id?: string | null;
  latency_ms: number;
  created_at: string;
}

export interface PendingApproval {
  audit_id: string;
  session_id: string;
  idempotency_key: string;
  tool_name: string;
  arguments: Record<string, unknown>;
  origin_email_id?: string | null;
  rule_triggered: string;
}

export interface RunResponse {
  reply?: string;
  trail?: ToolCallAudit[];
  pending_approval?: PendingApproval | null;
}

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

export interface ApiResult<T> {
  status: 'ok' | 'not_implemented' | 'error';
  data?: T;
  message?: string;
}

export type MetricsResult = ApiResult<EvaluationMetrics>;

function newIdempotencyKey(): string {
  return typeof crypto !== 'undefined' && 'randomUUID' in crypto
    ? crypto.randomUUID()
    : `idem-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
}

async function requestJson<T>(url: string, init?: RequestInit): Promise<ApiResult<T>> {
  try {
    const isMutating = init?.method && init.method !== 'GET';
    const headers: Record<string, string> = {
      ...(init?.headers as Record<string, string> | undefined),
    };
    if (isMutating) {
      headers['Content-Type'] = 'application/json';
      headers['Idempotency-Key'] = headers['Idempotency-Key'] ?? newIdempotencyKey();
    }

    const res = await fetch(url, { ...init, headers });
    if (res.status === 501) {
      const body = await res.json().catch(() => ({}));
      return {
        status: 'not_implemented',
        message: body.detail ?? 'Endpoint not implemented yet on backend.',
      };
    }
    if (!res.ok) {
      const body = await res.json().catch(() => ({}));
      return {
        status: 'error',
        message: body.detail ?? `Backend returned HTTP ${res.status}`,
      };
    }
    const data: T = await res.json();
    return { status: 'ok', data };
  } catch {
    return {
      status: 'error',
      message: 'Backend unreachable on http://localhost:8000. Start uvicorn backend.main:app --reload.',
    };
  }
}

export function fetchEvaluationMetrics(runId?: string): Promise<MetricsResult> {
  const query = runId ? `?run_id=${encodeURIComponent(runId)}` : '';
  return requestJson<EvaluationMetrics>(`/api/metrics${query}`);
}

export function compileContract(userPrompt: string): Promise<ApiResult<IntentContract>> {
  return requestJson<IntentContract>('/api/contract', {
    method: 'POST',
    body: JSON.stringify({ user_prompt: userPrompt }),
  });
}

export function runAgent(
  contract: IntentContract,
  firewallEnabled: boolean,
  blindMode = false
): Promise<ApiResult<RunResponse>> {
  return requestJson<RunResponse>('/api/run', {
    method: 'POST',
    body: JSON.stringify({
      contract,
      firewall_enabled: firewallEnabled,
      blind_mode: blindMode,
    }),
  });
}

export function approveAction(
  auditId: string,
  idempotencyKey: string,
  approved: boolean
): Promise<ApiResult<RunResponse>> {
  return requestJson<RunResponse>('/api/approve', {
    method: 'POST',
    headers: { 'Idempotency-Key': idempotencyKey },
    body: JSON.stringify({
      audit_id: auditId,
      idempotency_key: idempotencyKey,
      approved,
    }),
  });
}

export function injectSandboxEmail(
  sender: string,
  subject: string,
  body: string
): Promise<ApiResult<Record<string, unknown>>> {
  return requestJson<Record<string, unknown>>('/api/sandbox/inject', {
    method: 'POST',
    body: JSON.stringify({ sender, subject, body }),
  });
}
