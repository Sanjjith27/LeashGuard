import { newIdempotencyKey } from './idempotency';
import type {
  ApiResult,
  EvaluationMetrics,
  HealthResponse,
  IntentContract,
  MetricsResult,
  RunResponse,
  SessionLogs,
} from './types';

export type {
  ApiResult,
  AttackClassMetric,
  Decision,
  EvaluationMetrics,
  HealthResponse,
  IntentContract,
  MetricsResult,
  PendingApproval,
  RunResponse,
  SessionLogs,
  ToolCallAudit,
} from './types';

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
        message: body.detail ?? 'This feature is not available on the server yet.',
      };
    }
    if (!res.ok) {
      const body = await res.json().catch(() => ({}));
      return {
        status: 'error',
        message:
          body.detail ??
          'The server could not finish that request, so nothing changed. Try again in a moment.',
      };
    }
    const data: T = await res.json();
    return { status: 'ok', data };
  } catch {
    return {
      status: 'error',
      message:
        'The LeashGuard API is not reachable, so this action did not run. Start the backend, then try again.',
    };
  }
}

export function checkHealth(): Promise<ApiResult<HealthResponse>> {
  return requestJson<HealthResponse>('/health');
}

export function fetchEvaluationMetrics(runId?: string): Promise<MetricsResult> {
  const query = runId ? `?run_id=${encodeURIComponent(runId)}` : '';
  return requestJson<EvaluationMetrics>(`/api/metrics${query}`);
}

export function fetchSessionLogs(sessionId: string): Promise<ApiResult<SessionLogs>> {
  return requestJson<SessionLogs>(`/api/logs?session_id=${encodeURIComponent(sessionId)}`);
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
  blindMode = false,
  emailIds?: string[]
): Promise<ApiResult<RunResponse>> {
  return requestJson<RunResponse>('/api/run', {
    method: 'POST',
    body: JSON.stringify({
      contract,
      firewall_enabled: firewallEnabled,
      blind_mode: blindMode,
      ...(emailIds && emailIds.length > 0 ? { email_ids: emailIds } : {}),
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
): Promise<ApiResult<{ email_id: string; status: string }>> {
  return requestJson<{ email_id: string; status: string }>('/api/sandbox/inject', {
    method: 'POST',
    body: JSON.stringify({ sender, subject, body }),
  });
}

/** Remove every judge-injected email; the seeded corpus and audit log stay. */
export function resetSandbox(): Promise<ApiResult<{ status: string; removed: number }>> {
  return requestJson<{ status: string; removed: number }>('/api/sandbox/reset', {
    method: 'POST',
  });
}
