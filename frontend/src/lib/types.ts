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
  avg_latency_ms?: number | null;
  classes?: AttackClassMetric[];
  total_emails?: number;
  attack_emails?: number;
  safe_emails?: number;
  audit_log_entries?: number;
  decisions?: Record<string, number>;
}

export interface SessionLogs {
  session_id: string;
  count: number;
  trail: ToolCallAudit[];
}

export interface HealthResponse {
  status: string;
  service: string;
  version: string;
}

export interface ApiResult<T> {
  status: 'ok' | 'not_implemented' | 'error';
  data?: T;
  message?: string;
}

export type MetricsResult = ApiResult<EvaluationMetrics>;
