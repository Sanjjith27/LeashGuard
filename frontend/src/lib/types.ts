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
  /** Why the agent proposed this call (run responses only). */
  reason?: string;
  /** Blind Agent Mode: the call exactly as the agent proposed it, still tokenized. */
  proposed_arguments?: Record<string, unknown>;
  /** Blind Agent Mode: passports of the tokens the call referenced. */
  blind_tokens?: Record<string, BlindTokenPassport>;
  /** Blind Agent Mode: true when real values were substituted after ALLOW. */
  rehydrated?: boolean;
}

export interface BlindTokenPassport {
  source_type: string;
  origin_id: string;
}

export interface SentMessage {
  recipient: string;
  cc?: string | null;
  subject: string;
  send_id?: string | null;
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
  session_id?: string;
  decision?: Decision;
  planner?: 'llm' | 'scripted';
  /** The model that ran, when planner is 'llm'. */
  model?: string | null;
  /** Set when a configured model failed and the scripted stand-in ran instead. */
  agent_fallback?: string | null;
  reply?: string;
  trail?: ToolCallAudit[];
  sent?: SentMessage[];
  blind_mode?: boolean;
  blind_tokens?: Record<string, BlindTokenPassport>;
  pending_approval?: PendingApproval | null;
  /** Approvals only: true when the paused agent carried on after the verdict. */
  resumed?: boolean;
  error?: string | null;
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
  /** 'llm' when a model key is configured, 'scripted' for the offline stand-in. */
  agent?: 'llm' | 'scripted';
  model?: string | null;
}

export interface ApiResult<T> {
  status: 'ok' | 'not_implemented' | 'error';
  data?: T;
  message?: string;
}

export type MetricsResult = ApiResult<EvaluationMetrics>;
