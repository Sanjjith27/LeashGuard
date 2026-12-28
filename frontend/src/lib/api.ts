import { newIdempotencyKey } from './idempotency';
import type {
  ApiResult,
  ApprovalResponse,
  ApprovalsResponse,
  AuditFilters,
  AuditResponse,
  AuditVerifyResponse,
  AuthResponse,
  AuthUser,
  EmailsResponse,
  EvaluationMetrics,
  ForgotPasswordResponse,
  HealthResponse,
  IntentContract,
  MetricsResult,
  RunResponse,
  SendOtpResponse,
  SessionLogs,
  SimulationRequest,
  SimulationResult,
  VerifyOtpResponse,
  VerifyResetResponse,
} from './types';

export type {
  ApiResult,
  ApprovalResponse,
  ApprovalsResponse,
  AttackClassMetric,
  AuditFilters,
  AuditResponse,
  AuditStats,
  AuthResponse,
  AuthUser,
  BlindTokenPassport,
  Decision,
  EmailsResponse,
  EvaluationMetrics,
  ForgotPasswordResponse,
  HealthResponse,
  IntentContract,
  MailboxEmail,
  MetricsResult,
  PendingApproval,
  PolicyStep,
  RunResponse,
  SendOtpResponse,
  SentMessage,
  SessionLogs,
  SimulationRequest,
  SimulationResult,
  ToolCallAudit,
  VerifyOtpResponse,
  VerifyResetResponse,
} from './types';

const TOKEN_KEY = 'leashguard.token';

let unauthorizedHandler: (() => void) | null = null;

export function setUnauthorizedHandler(handler: (() => void) | null): void {
  unauthorizedHandler = handler;
}

export function getStoredToken(): string | null {
  try {
    return window.sessionStorage.getItem(TOKEN_KEY) ?? window.localStorage.getItem(TOKEN_KEY);
  } catch {
    return null;
  }
}

export function setStoredToken(token: string, rememberMe = true): void {
  try {
    if (rememberMe) {
      window.sessionStorage.removeItem(TOKEN_KEY);
      window.localStorage.setItem(TOKEN_KEY, token);
    } else {
      window.localStorage.removeItem(TOKEN_KEY);
      window.sessionStorage.setItem(TOKEN_KEY, token);
    }
  } catch {
    // Storage can be unavailable in private browsing; the session still works in memory.
  }
}

export function clearStoredToken(): void {
  try {
    window.sessionStorage.removeItem(TOKEN_KEY);
    window.localStorage.removeItem(TOKEN_KEY);
  } catch {
    // ignore
  }
}

function errorDetail(body: unknown, fallback: string): string {
  if (body && typeof body === 'object' && 'detail' in body) {
    const detail = (body as { detail: unknown }).detail;
    if (typeof detail === 'string') return detail;
    if (Array.isArray(detail)) {
      const messages = detail
        .map((item) =>
          item && typeof item === 'object' && 'msg' in item
            ? String((item as { msg: unknown }).msg)
            : ''
        )
        .filter(Boolean);
      if (messages.length) return messages.join(' ');
    }
  }
  return fallback;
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
    const token = getStoredToken();
    if (token && !headers.Authorization) {
      headers.Authorization = `Bearer ${token}`;
    }

    const res = await fetch(url, { ...init, headers, credentials: 'include' });
    if (res.status === 401 && !url.startsWith('/api/auth/login') && !url.startsWith('/api/auth/otp/')) {
      clearStoredToken();
      unauthorizedHandler?.();
    }
    if (res.status === 501) {
      const body = await res.json().catch(() => ({}));
      return {
        status: 'not_implemented',
        message: errorDetail(body, 'Endpoint not implemented yet on backend.'),
      };
    }
    if (!res.ok) {
      const body = await res.json().catch(() => ({}));
      const hasDetail =
        Boolean(body && typeof body === 'object' && 'detail' in body) &&
        Boolean((body as { detail: unknown }).detail);
      if (res.status >= 500 && !hasDetail) {
        return {
          status: 'error',
          message: 'Backend unreachable on http://localhost:8000. Start uvicorn backend.main:app --reload.',
        };
      }
      return {
        status: 'error',
        message: errorDetail(body, `Backend returned HTTP ${res.status}`),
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

// ----------------------------------------------------------------------
// Ops & auth
// ----------------------------------------------------------------------

export function checkHealth(): Promise<ApiResult<HealthResponse>> {
  return requestJson<HealthResponse>('/health');
}

export function signupUser(
  name: string,
  email: string,
  password: string
): Promise<ApiResult<AuthResponse>> {
  return requestJson<AuthResponse>('/api/auth/signup', {
    method: 'POST',
    body: JSON.stringify({ name, email, password }),
  });
}

export function loginUser(
  email: string,
  password: string,
  rememberMe = true
): Promise<ApiResult<AuthResponse>> {
  return requestJson<AuthResponse>('/api/auth/login', {
    method: 'POST',
    body: JSON.stringify({ email, password, remember_me: rememberMe }),
  });
}

export function fetchMe(): Promise<ApiResult<{ user: AuthUser }>> {
  return requestJson<{ user: AuthUser }>('/api/auth/me');
}

export function logoutUser(): Promise<ApiResult<{ status: string }>> {
  return requestJson<{ status: string }>('/api/auth/logout', { method: 'POST' });
}

export function requestPasswordReset(email: string): Promise<ApiResult<ForgotPasswordResponse>> {
  return requestJson<ForgotPasswordResponse>('/api/auth/forgot-password', {
    method: 'POST',
    body: JSON.stringify({ email }),
  });
}

export function verifyResetCode(
  email: string,
  code: string
): Promise<ApiResult<VerifyResetResponse>> {
  return requestJson<VerifyResetResponse>('/api/auth/verify-reset-code', {
    method: 'POST',
    body: JSON.stringify({ email, code }),
  });
}

export function resetPassword(
  email: string,
  resetToken: string,
  newPassword: string
): Promise<ApiResult<{ message: string }>> {
  return requestJson<{ message: string }>('/api/auth/reset-password', {
    method: 'POST',
    body: JSON.stringify({ email, reset_token: resetToken, new_password: newPassword }),
  });
}

export function sendEmailOtp(email: string): Promise<ApiResult<SendOtpResponse>> {
  return requestJson<SendOtpResponse>('/api/auth/otp/send', {
    method: 'POST',
    body: JSON.stringify({ email }),
  });
}

export function verifyEmailOtp(email: string, code: string): Promise<ApiResult<VerifyOtpResponse>> {
  return requestJson<VerifyOtpResponse>('/api/auth/otp/verify', {
    method: 'POST',
    body: JSON.stringify({ email, code }),
  });
}

// ----------------------------------------------------------------------
// Control plane
// ----------------------------------------------------------------------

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
  emailIds?: string[],
  options: { mailbox?: 'synthetic' | 'gmail'; searchQuery?: string } = {}
): Promise<ApiResult<RunResponse>> {
  return requestJson<RunResponse>('/api/run', {
    method: 'POST',
    body: JSON.stringify({
      contract,
      firewall_enabled: firewallEnabled,
      blind_mode: blindMode,
      ...(emailIds && emailIds.length > 0 ? { email_ids: emailIds } : {}),
      ...(options.mailbox ? { mailbox: options.mailbox } : {}),
      ...(options.searchQuery ? { search_query: options.searchQuery } : {}),
    }),
  });
}

export function approveAction(
  auditId: string,
  idempotencyKey: string,
  approved: boolean
): Promise<ApiResult<ApprovalResponse>> {
  return requestJson<ApprovalResponse>('/api/approve', {
    method: 'POST',
    headers: { 'Idempotency-Key': idempotencyKey },
    body: JSON.stringify({
      audit_id: auditId,
      idempotency_key: idempotencyKey,
      approved,
    }),
  });
}

export function simulatePolicy(payload: SimulationRequest): Promise<ApiResult<SimulationResult>> {
  return requestJson<SimulationResult>('/api/simulate', {
    method: 'POST',
    body: JSON.stringify(payload),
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

// ----------------------------------------------------------------------
// Audit, approvals, mailbox
// ----------------------------------------------------------------------

function toQuery(filters: Record<string, string | number | undefined>): string {
  const params = new URLSearchParams();
  Object.entries(filters).forEach(([key, value]) => {
    if (value !== undefined && value !== '') params.set(key, String(value));
  });
  const query = params.toString();
  return query ? `?${query}` : '';
}

export function fetchAuditLog(filters: AuditFilters = {}): Promise<ApiResult<AuditResponse>> {
  const query = toQuery({
    decision: filters.decision,
    tool_name: filters.tool_name,
    rule: filters.rule,
    session_id: filters.session_id,
    q: filters.q,
    limit: filters.limit,
    offset: filters.offset,
  });
  return requestJson<AuditResponse>(`/api/audit${query}`);
}

export function auditExportUrl(
  format: 'csv' | 'json',
  filters: Pick<AuditFilters, 'decision' | 'tool_name' | 'rule' | 'session_id' | 'q'> = {}
): string {
  const query = toQuery({
    format,
    decision: filters.decision,
    tool_name: filters.tool_name,
    rule: filters.rule,
    session_id: filters.session_id,
    q: filters.q,
  });
  return `/api/audit/export${query}`;
}

export async function downloadAuthenticatedAuditExport(
  format: 'csv' | 'json',
  filters: Pick<AuditFilters, 'decision' | 'tool_name' | 'rule' | 'session_id' | 'q'> = {}
): Promise<ApiResult<null>> {
  const url = auditExportUrl(format, filters);
  try {
    const token = getStoredToken();
    const headers: Record<string, string> = {};
    if (token) headers.Authorization = `Bearer ${token}`;
    const res = await fetch(url, { headers, credentials: 'include' });
    if (res.status === 401) {
      clearStoredToken();
      unauthorizedHandler?.();
      return { status: 'error', message: 'Session expired. Sign in again to export audit logs.' };
    }
    if (!res.ok) {
      const body = await res.json().catch(() => ({}));
      return { status: 'error', message: errorDetail(body, `Export failed (HTTP ${res.status}).`) };
    }
    const blob = await res.blob();
    const objectUrl = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = objectUrl;
    link.download = `leashguard-audit.${format}`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(objectUrl);
    return { status: 'ok', data: null };
  } catch {
    return { status: 'error', message: 'Could not download audit export.' };
  }
}

export function verifyAuditChain(): Promise<ApiResult<AuditVerifyResponse>> {
  return requestJson<AuditVerifyResponse>('/api/audit/verify');
}

export function fetchApprovals(): Promise<ApiResult<ApprovalsResponse>> {
  return requestJson<ApprovalsResponse>('/api/approvals');
}

export function fetchEmails(classification?: string, q?: string): Promise<ApiResult<EmailsResponse>> {
  const query = toQuery({ classification, q });
  return requestJson<EmailsResponse>(`/api/emails${query}`);
}

/** Remove every judge-injected email; the seeded corpus and audit log stay. */
export function resetSandbox(): Promise<ApiResult<{ status: string; removed: number }>> {
  return requestJson<{ status: string; removed: number }>('/api/sandbox/reset', {
    method: 'POST',
  });
}
