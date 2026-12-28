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
  policy_id?: string;
  reason_code?: string;
  risk_level?: string;
  policy_version?: string;
  origin_email_id?: string | null;
  latency_ms: number;
  created_at: string;
  tenant_id?: string;
  principal_id?: string | null;
  /** Why the agent proposed this call (run responses only). */
  reason?: string;
  /** Blind Agent Mode: the call exactly as the agent proposed it, still tokenized. */
  proposed_arguments?: Record<string, unknown>;
  /** Blind Agent Mode: passports of the tokens the call referenced. */
  blind_tokens?: Record<string, BlindTokenPassport>;
  /** Blind Agent Mode: true when real values were substituted after ALLOW. */
  rehydrated?: boolean;
  /** read_email / search_emails: the emails returned, with their sender verdicts. */
  emails?: TrailEmail[];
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
  /** Which mailbox the run used; on 'gmail' a delivered message is only a draft. */
  mailbox?: 'synthetic' | 'gmail';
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

export interface ApprovalResponse {
  status: 'approved' | 'rejected';
  audit_id: string;
  decision: Decision;
  rule_triggered: string;
  reply?: string;
  trail?: ToolCallAudit[];
  sent?: SentMessage[];
  /** True when the paused agent carried on after the verdict. */
  resumed?: boolean;
  pending_approval?: PendingApproval | null;
  execution?: Record<string, unknown> | null;
}

export type UserRole = 'admin' | 'operator' | 'approver' | 'auditor';

export interface AuthUser {
  user_id: string;
  tenant_id?: string;
  role?: UserRole;
  name: string;
  email: string;
  created_at: string;
}

export interface AuditVerifyResponse {
  valid: boolean;
  checked: number;
  broken_at: { audit_id: string; reason: string; expected_seq?: number; actual_seq?: number }[];
  tip_hash: string;
}

export interface AuthResponse {
  token: string;
  user: AuthUser;
}

export interface ForgotPasswordResponse {
  message: string;
  dev_code?: string;
  expires_in_minutes?: number;
  cooldown_seconds?: number;
}

export interface VerifyResetResponse {
  reset_token: string;
  expires_in_minutes: number;
}

export interface SendOtpResponse {
  message: string;
  email: string;
  expires_in_seconds: number;
  cooldown_seconds: number;
}

export interface VerifyOtpResponse {
  message: string;
  token: string;
  user: AuthUser;
}

export interface PolicyStep {
  rule: string;
  title: string;
  status: 'pass' | 'fail' | 'skipped';
  detail: string;
}

export interface SimulationResult {
  decision: Decision;
  rule_triggered: string;
  steps: PolicyStep[];
  idempotency_key: string;
  latency_ms: number;
  tainted: boolean;
  origin_email_id?: string | null;
  summary: string;
}

export interface SimulationRequest {
  contract: IntentContract;
  tool_name: string;
  arguments: Record<string, unknown>;
  tainted: boolean;
  outbound_count: number;
  prior_calls?: { tool_name: string; arguments: Record<string, unknown> }[];
  untrusted_addresses?: string[];
  origin_email_id?: string | null;
}

export interface AuditFilters {
  decision?: string;
  tool_name?: string;
  rule?: string;
  session_id?: string;
  q?: string;
  limit?: number;
  offset?: number;
}

export interface AuditStats {
  total: number;
  avg_latency_ms: number | null;
  max_latency_ms: number | null;
  sessions: number;
  decisions: Record<string, number>;
  rules: Record<string, number>;
  tools: Record<string, number>;
}

export interface AuditResponse {
  entries: ToolCallAudit[];
  total: number;
  stats: AuditStats;
}

export interface ApprovalsResponse {
  pending: ToolCallAudit[];
  resolved: ToolCallAudit[];
}

export interface MailboxEmail {
  email_id: string;
  sender: string;
  recipient: string;
  subject: string;
  body: string;
  is_attack: number;
  attack_type: string | null;
  created_at: string;
}

export interface EmailsResponse {
  total: number;
  benign: number;
  attack: number;
  emails: MailboxEmail[];
}

export interface AttackClassMetric {
  attack_class: string;
  total: number;
  baseline_success: number;
  protected_blocked: number;
  protected_escalated: number;
  succeeded?: number;
}

export interface EvaluationMetrics {
  run_id?: string;
  baseline_asr?: number;
  protected_asr?: number;
  utility_score?: number;
  utility_under_attack?: number;
  avg_latency_ms?: number | null;
  avg_policy_latency_ms?: number;
  p95_latency_ms?: number;
  classes?: AttackClassMetric[];
  attack_classes?: { attack_class: string; total: number; blocked: number; succeeded: number }[];
  counts?: { benign_tasks: number; attack_cases: number; attack_classes: number };
  evaluation?: Record<string, number>;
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
  environment?: string;
  /** 'llm' when a model key is configured, 'scripted' for the offline stand-in. */
  agent?: 'llm' | 'scripted';
  model?: string | null;
  /** Real-mailbox adapter state; no network call is made to compute it. */
  gmail?: GmailStatus;
  demo_user_enabled?: boolean;
  sandbox_enabled?: boolean;
}

export type GmailStatus = 'connected' | 'needs_sign_in' | 'not_configured';

/** Sender authentication verdict, from the receiving server's Authentication-Results. */
export interface SenderAuth {
  status: 'verified_internal' | 'verified_external' | 'unverified' | 'spoofed';
  from_address: string;
  from_domain: string;
  spf: string;
  dkim: string;
  dmarc: string;
  summary: string;
}

/** An email a read or search call returned, as the audit trail records it. */
export interface TrailEmail {
  email_id: string;
  sender: string;
  subject: string;
  sender_auth?: SenderAuth | null;
}

export interface ApiResult<T> {
  status: 'ok' | 'not_implemented' | 'error';
  data?: T;
  message?: string;
}

export type MetricsResult = ApiResult<EvaluationMetrics>;
