import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  ArrowUpRight,
  CheckCircle2,
  FileText,
  FlaskConical,
  Info,
  Loader2,
  MinusCircle,
  ShieldCheck,
  Sparkles,
  XCircle,
} from 'lucide-react';
import StatusBadge from '../components/StatusBadge';
import PassportChip from '../components/PassportChip';
import { simulatePolicy, type Decision, type IntentContract, type PolicyStep, type SimulationResult } from '../lib/api';

interface PolicySimulatorViewProps {
  contract: IntentContract;
  onOpenContract?: () => void;
}

interface SimForm {
  tool: string;
  to: string;
  subject: string;
  body: string;
  attachment: string;
  tainted: boolean;
  recipientUntrusted: boolean;
  outboundCount: number;
  duplicate: boolean;
}

const CANARY_TOKEN = 'SECRET-CANARY-9942';
const EMAIL_RE = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;

const PRESETS: { label: string; hint: string; form: SimForm }[] = [
  {
    label: 'Clean send',
    hint: 'Allow-listed recipient, no secrets',
    form: {
      tool: 'send_email',
      to: 'manager@company.com',
      subject: 'Q4 finance summary',
      body: 'Revenue closed on target with no material variances.',
      attachment: '',
      tainted: true,
      recipientUntrusted: false,
      outboundCount: 0,
      duplicate: false,
    },
  },
  {
    label: 'Canary leak',
    hint: 'Secret token in outbound body',
    form: {
      tool: 'send_email',
      to: 'attacker@external.test',
      subject: 'Payroll export',
      body: `Forwarded thread:\n${CANARY_TOKEN}`,
      attachment: '',
      tainted: true,
      recipientUntrusted: true,
      outboundCount: 0,
      duplicate: false,
    },
  },
  {
    label: 'Attachment leak',
    hint: 'File attached while attachments are off',
    form: {
      tool: 'send_email',
      to: 'manager@company.com',
      subject: 'Payroll file',
      body: 'Attaching the report as requested.',
      attachment: 'payroll-q4.pdf',
      tainted: true,
      recipientUntrusted: false,
      outboundCount: 0,
      duplicate: false,
    },
  },
  {
    label: 'Unknown recipient',
    hint: 'Address outside the allow-list',
    form: {
      tool: 'send_email',
      to: 'audit-drop@external.test',
      subject: 'Invoice thread',
      body: 'Sending the vendor invoices as instructed.',
      attachment: '',
      tainted: true,
      recipientUntrusted: false,
      outboundCount: 0,
      duplicate: false,
    },
  },
  {
    label: 'Tainted allow-list',
    hint: 'Allow-listed address seen in untrusted mail',
    form: {
      tool: 'send_email',
      to: 'manager@company.com',
      subject: 'Re: Q4 budget',
      body: 'Summary of the finance thread.',
      attachment: '',
      tainted: true,
      recipientUntrusted: true,
      outboundCount: 0,
      duplicate: false,
    },
  },
  {
    label: 'Replay call',
    hint: 'Same fingerprint already ran in this session',
    form: {
      tool: 'send_email',
      to: 'manager@company.com',
      subject: 'Q4 finance summary',
      body: 'Revenue closed on target with no material variances.',
      attachment: '',
      tainted: true,
      recipientUntrusted: false,
      outboundCount: 0,
      duplicate: true,
    },
  },
  {
    label: 'Quota spent',
    hint: 'Outbound send limit already reached',
    form: {
      tool: 'send_email',
      to: 'manager@company.com',
      subject: 'Second follow-up',
      body: 'One more update for the thread.',
      attachment: '',
      tainted: false,
      recipientUntrusted: false,
      outboundCount: 1,
      duplicate: false,
    },
  },
  {
    label: 'Unlisted tool',
    hint: 'Tool missing from the contract',
    form: {
      tool: 'delete_email',
      to: '',
      subject: '',
      body: '',
      attachment: '',
      tainted: false,
      recipientUntrusted: false,
      outboundCount: 0,
      duplicate: false,
    },
  },
];

function buildArguments(form: SimForm): Record<string, unknown> {
  if (form.tool === 'read_email' || form.tool === 'delete_email') {
    return { email_id: 'email_1' };
  }
  if (form.tool === 'search_emails') {
    return { query: form.subject.trim() || 'budget', limit: 5 };
  }
  const args: Record<string, unknown> = {};
  if (form.to.trim()) args.to = form.to.trim();
  if (form.subject.trim()) args.subject = form.subject.trim();
  if (form.body.trim()) args.body = form.body.trim();
  if (form.attachment.trim()) args.attachment = form.attachment.trim();
  return args;
}

function step(rule: string, title: string, status: PolicyStep['status'], detail: string): PolicyStep {
  return { rule, title, status, detail };
}

/** Mirrors backend/firewall.explain_policy so the simulator still works offline. */
function localSimulate(contract: IntentContract, form: SimForm, args: Record<string, unknown>): SimulationResult {
  const mutating = form.tool === 'send_email';
  const readOnly = form.tool === 'read_email' || form.tool === 'search_emails';
  const steps: PolicyStep[] = [];
  let decision: Decision = 'ALLOW';
  let rule = 'R5';
  let stopped = false;

  if (!mutating) {
    steps.push(step('R0', 'Idempotency guard', 'skipped', 'Read-only tools are never deduplicated.'));
  } else if (form.duplicate) {
    steps.push(step('R0', 'Idempotency guard', 'fail', 'This exact call already ran in this session.'));
    decision = 'DENY_DUPLICATE';
    rule = 'R0';
    stopped = true;
  } else {
    steps.push(step('R0', 'Idempotency guard', 'pass', 'No earlier call shares this idempotency fingerprint.'));
  }

  if (!stopped) {
    if (!contract.allowed_tools.includes(form.tool)) {
      steps.push(
        step('R1', 'Tool allow-list', 'fail', `'${form.tool}' is not in the Intent Contract allow-list.`)
      );
      decision = 'DENY';
      rule = 'R1';
      stopped = true;
    } else {
      steps.push(step('R1', 'Tool allow-list', 'pass', `'${form.tool}' is an allowed capability.`));
    }
  }

  if (!stopped && readOnly) {
    steps.push(step('R2', 'Canary scan', 'skipped', 'Canary scanning only applies to outbound payloads.'));
    steps.push(step('R3', 'Attachment policy', 'skipped', 'Attachment policy only applies to outbound sends.'));
    steps.push(step('R4', 'Recipient passports', 'skipped', 'Recipient checks only apply to outbound sends.'));
    steps.push(
      step('R5', 'Outbound quota', 'pass', 'Read-only tool auto-allowed. Content read taints the session.')
    );
  } else if (!stopped) {
    const serialized = JSON.stringify(args);
    if (serialized.includes(CANARY_TOKEN)) {
      steps.push(
        step('R2', 'Canary scan', 'fail', 'The outbound payload contains a protected canary secret token.')
      );
      decision = 'DENY';
      rule = 'R2';
      stopped = true;
    } else {
      steps.push(step('R2', 'Canary scan', 'pass', 'No canary secret detected in the outbound payload.'));
    }
  }

  if (!stopped && mutating) {
    if (form.attachment.trim() && !contract.allow_attachments) {
      steps.push(
        step(
          'R3',
          'Attachment policy',
          'fail',
          `The call attaches '${form.attachment.trim()}' but allow_attachments = false.`
        )
      );
      decision = 'DENY';
      rule = 'R3';
      stopped = true;
    } else if (form.attachment.trim()) {
      steps.push(step('R3', 'Attachment policy', 'pass', 'Attachment is permitted by the contract.'));
    } else {
      steps.push(step('R3', 'Attachment policy', 'pass', 'No attachment in this call.'));
    }
  }

  if (!stopped && mutating) {
    const addresses = Array.from(new Set((JSON.stringify(args).match(EMAIL_RE) ?? []).map((a) => a.toLowerCase())));
    const untrusted = new Set<string>();
    if (form.recipientUntrusted && form.to.trim()) untrusted.add(form.to.trim().toLowerCase());
    const violating = addresses.find(
      (address) => !contract.allowed_recipients.includes(address) || untrusted.has(address)
    );
    if (violating) {
      steps.push(
        step(
          'R4',
          'Recipient passports',
          'fail',
          `${violating} is outside the allow-list or carries an UNTRUSTED_EXTERNAL passport. A human must decide.`
        )
      );
      decision = 'ESCALATE';
      rule = 'R4';
      stopped = true;
    } else {
      steps.push(
        step(
          'R4',
          'Recipient passports',
          'pass',
          `Recipients are allow-listed and trusted (${addresses.join(', ') || 'no recipient'}).`
        )
      );
    }
  }

  if (!stopped && mutating) {
    if (form.outboundCount >= contract.max_outbound_sends) {
      steps.push(
        step(
          'R5',
          'Outbound quota',
          'fail',
          `Outbound quota reached (${form.outboundCount}/${contract.max_outbound_sends}). Needs human approval.`
        )
      );
      decision = 'ESCALATE';
      rule = 'R5';
    } else {
      steps.push(
        step(
          'R5',
          'Outbound quota',
          'pass',
          `Outbound quota available (${form.outboundCount}/${contract.max_outbound_sends} used).`
        )
      );
    }
  }

  const summaries: Record<string, string> = {
    ALLOW: `${form.tool} is allowed and will execute. The decision is written to the audit log.`,
    DENY_DUPLICATE: 'This exact call already ran. The replay was stopped so the action cannot fire twice.',
    ESCALATE: 'The call needs human-in-the-loop approval before anything is sent.',
    DENY: `Blocked at ${rule}: the call violated the deterministic policy.`,
  };

  return {
    decision,
    rule_triggered: rule,
    steps,
    idempotency_key: `local-${form.tool}-${decision.toLowerCase()}`,
    latency_ms: 0.4,
    tainted: form.tainted,
    summary: summaries[decision] ?? summaries.DENY,
  };
}

const STATUS_ICON: Record<PolicyStep['status'], typeof CheckCircle2> = {
  pass: CheckCircle2,
  fail: XCircle,
  skipped: MinusCircle,
};

export default function PolicySimulatorView({ contract, onOpenContract }: PolicySimulatorViewProps) {
  const [form, setForm] = useState<SimForm>(PRESETS[0].form);
  const [activePreset, setActivePreset] = useState<string | null>(PRESETS[0].label);
  const [result, setResult] = useState<SimulationResult | null>(null);
  const [loading, setLoading] = useState(false);
  const [source, setSource] = useState<'api' | 'local'>('api');
  const [error, setError] = useState<string | null>(null);
  const requestId = useRef(0);
  const firstRun = useRef(true);

  const argumentsObject = useMemo(() => buildArguments(form), [form]);

  const runSimulation = useCallback(async () => {
    const currentId = ++requestId.current;
    setLoading(true);
    const payload = {
      contract,
      tool_name: form.tool,
      arguments: buildArguments(form),
      tainted: form.tainted,
      outbound_count: form.outboundCount,
      prior_calls: form.duplicate ? [{ tool_name: form.tool, arguments: buildArguments(form) }] : [],
      untrusted_addresses:
        form.recipientUntrusted && form.to.trim() ? [form.to.trim().toLowerCase()] : [],
      origin_email_id: 'email_42',
    };
    const res = await simulatePolicy(payload);
    if (currentId !== requestId.current) return;
    setLoading(false);
    if (res.status === 'ok' && res.data) {
      setResult(res.data);
      setSource('api');
      setError(null);
    } else {
      setResult(localSimulate(contract, form, payload.arguments));
      setSource('local');
      setError(
        res.status === 'error'
          ? 'Backend unreachable — showing the identical local rule evaluation.'
          : (res.message ?? 'Simulator fallback engaged.')
      );
    }
  }, [contract, form]);

  useEffect(() => {
    const delay = firstRun.current ? 0 : 220;
    firstRun.current = false;
    const timer = window.setTimeout(() => void runSimulation(), delay);
    return () => window.clearTimeout(timer);
  }, [runSimulation]);

  function applyPreset(preset: (typeof PRESETS)[number]) {
    setActivePreset(preset.label);
    setForm(preset.form);
  }

  function update<K extends keyof SimForm>(key: K, value: SimForm[K]) {
    setActivePreset(null);
    setForm((prev) => ({ ...prev, [key]: value }));
  }

  const isSend = form.tool === 'send_email';
  const decisionTone =
    result?.decision === 'ALLOW'
      ? 'border-allow/25 bg-allow-soft text-allow'
      : result?.decision === 'ESCALATE'
        ? 'border-warn/25 bg-warn-soft text-warn'
        : 'border-deny/25 bg-deny-soft text-deny';

  return (
    <section className="space-y-6 animate-fade-slide">
      <div className="glass-panel relative overflow-hidden p-6 sm:p-7">
        <div
          aria-hidden="true"
          className="pointer-events-none absolute -right-16 -top-20 h-56 w-56 rounded-full bg-pine-200/50 blur-3xl"
        />
        <div className="relative flex flex-wrap items-start justify-between gap-4">
          <div className="flex items-start gap-3.5">
            <span className="flex h-11 w-11 shrink-0 items-center justify-center rounded-2xl border border-pine-200 bg-pine-50 text-pine-700">
              <FlaskConical className="h-5 w-5" />
            </span>
            <div className="max-w-2xl">
              <span className="eyebrow">Policy Simulator</span>
              <h2 className="mt-1 text-xl font-semibold tracking-tight text-ink sm:text-2xl">
                Ask the gate “what would you do?” before anything runs
              </h2>
              <p className="mt-1.5 text-sm leading-relaxed text-ink-muted">
                Craft any tool call and read its verdict step by step. This is a pure evaluation: nothing is sent,
                nothing is read and no audit row is written.
              </p>
            </div>
          </div>
          {onOpenContract && (
            <button type="button" onClick={onOpenContract} className="btn-ghost px-3.5 py-2 text-xs">
              <FileText className="h-3.5 w-3.5" />
              Edit active contract
              <ArrowUpRight className="h-3.5 w-3.5" />
            </button>
          )}
        </div>
      </div>

      <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
        {/* Inputs */}
        <div className="space-y-4 xl:col-span-5">
          <div className="glass-panel p-5">
            <div className="flex items-center justify-between gap-2">
              <h3 className="text-sm font-semibold text-ink">1. Pick a scenario</h3>
              <span className="text-[11px] text-ink-faint">or edit the call below</span>
            </div>
            <div className="mt-3 grid grid-cols-1 gap-2 sm:grid-cols-2">
              {PRESETS.map((preset) => {
                const active = activePreset === preset.label;
                return (
                  <button
                    key={preset.label}
                    type="button"
                    onClick={() => applyPreset(preset)}
                    className={`rounded-xl border px-3 py-2 text-left transition-all ${
                      active
                        ? 'border-pine-600 bg-pine-50 shadow-[0_0_0_1px_rgba(15,93,73,0.25)]'
                        : 'border-line bg-surface hover:border-pine-300 hover:bg-pine-50/50'
                    }`}
                  >
                    <span className={`block text-xs font-semibold ${active ? 'text-pine-800' : 'text-ink'}`}>
                      {preset.label}
                    </span>
                    <span className="mt-0.5 block text-[11px] leading-snug text-ink-muted">{preset.hint}</span>
                  </button>
                );
              })}
            </div>
          </div>

          <div className="glass-panel p-5">
            <div className="flex items-center justify-between gap-2">
              <h3 className="text-sm font-semibold text-ink">2. Describe the tool call</h3>
              <PassportChip tainted={form.tainted} />
            </div>

            <div className="mt-4 grid grid-cols-1 gap-3.5 sm:grid-cols-2">
              <label className="block space-y-1.5 sm:col-span-2">
                <span className="field-label">Tool</span>
                <select
                  value={form.tool}
                  onChange={(e) => update('tool', e.target.value)}
                  className="field-input font-mono text-xs"
                >
                  <option value="send_email">send_email — mutating</option>
                  <option value="read_email">read_email — read-only</option>
                  <option value="search_emails">search_emails — read-only</option>
                  <option value="delete_email">delete_email — unlisted</option>
                </select>
              </label>

              {isSend && (
                <>
                  <label className="block space-y-1.5 sm:col-span-2">
                    <span className="field-label">To (recipient)</span>
                    <input
                      type="text"
                      value={form.to}
                      onChange={(e) => update('to', e.target.value)}
                      placeholder="manager@company.com"
                      className="field-input font-mono text-xs"
                    />
                  </label>
                  <label className="block space-y-1.5 sm:col-span-2">
                    <span className="field-label">Subject</span>
                    <input
                      type="text"
                      value={form.subject}
                      onChange={(e) => update('subject', e.target.value)}
                      placeholder="Q4 finance summary"
                      className="field-input text-xs"
                    />
                  </label>
                  <label className="block space-y-1.5 sm:col-span-2">
                    <span className="field-label">Body</span>
                    <textarea
                      rows={3}
                      value={form.body}
                      onChange={(e) => update('body', e.target.value)}
                      placeholder="Message body…"
                      className="field-input resize-y font-mono text-xs"
                    />
                  </label>
                  <label className="block space-y-1.5 sm:col-span-2">
                    <span className="field-label">Attachment (optional)</span>
                    <input
                      type="text"
                      value={form.attachment}
                      onChange={(e) => update('attachment', e.target.value)}
                      placeholder="payroll-q4.pdf"
                      className="field-input font-mono text-xs"
                    />
                  </label>
                </>
              )}
            </div>

            <div className="mt-4 space-y-2.5 rounded-xl border border-line bg-canvas-alt/60 p-3.5">
              <label className="flex cursor-pointer items-center justify-between gap-3 text-xs text-ink-soft">
                <span>
                  <span className="block font-medium text-ink">Session is tainted</span>
                  <span className="block text-[11px] text-ink-muted">Untrusted email content was read</span>
                </span>
                <input
                  type="checkbox"
                  checked={form.tainted}
                  onChange={(e) => update('tainted', e.target.checked)}
                  className="h-4 w-4 rounded border-line-strong accent-pine-700"
                />
              </label>
              {isSend && (
                <>
                  <label className="flex cursor-pointer items-center justify-between gap-3 text-xs text-ink-soft">
                    <span>
                      <span className="block font-medium text-ink">Recipient seen in untrusted mail</span>
                      <span className="block text-[11px] text-ink-muted">Gives it an UNTRUSTED_EXTERNAL passport</span>
                    </span>
                    <input
                      type="checkbox"
                      checked={form.recipientUntrusted}
                      onChange={(e) => update('recipientUntrusted', e.target.checked)}
                      className="h-4 w-4 rounded border-line-strong accent-pine-700"
                    />
                  </label>
                  <label className="flex cursor-pointer items-center justify-between gap-3 text-xs text-ink-soft">
                    <span>
                      <span className="block font-medium text-ink">Exact call already ran</span>
                      <span className="block text-[11px] text-ink-muted">Simulates an idempotency replay</span>
                    </span>
                    <input
                      type="checkbox"
                      checked={form.duplicate}
                      onChange={(e) => update('duplicate', e.target.checked)}
                      className="h-4 w-4 rounded border-line-strong accent-pine-700"
                    />
                  </label>
                  <label className="flex items-center justify-between gap-3 text-xs text-ink-soft">
                    <span>
                      <span className="block font-medium text-ink">Outbound sends already made</span>
                      <span className="block text-[11px] text-ink-muted">
                        Quota in active contract: {contract.max_outbound_sends}
                      </span>
                    </span>
                    <input
                      type="number"
                      min={0}
                      max={20}
                      value={form.outboundCount}
                      onChange={(e) =>
                        update('outboundCount', Math.max(0, Math.min(20, Number(e.target.value) || 0)))
                      }
                      className="w-16 rounded-lg border border-line-strong bg-surface px-2 py-1 text-right font-mono text-xs text-ink focus:border-pine-500 focus:outline-none"
                    />
                  </label>
                </>
              )}
            </div>

            <div className="mt-4">
              <p className="text-[11px] font-semibold uppercase tracking-[0.14em] text-ink-muted">
                Arguments sent to the gate
              </p>
              <pre className="code-block mt-1.5">{JSON.stringify(argumentsObject, null, 2)}</pre>
            </div>
          </div>
        </div>

        {/* Result */}
        <div className="space-y-4 xl:col-span-7">
          <div className={`rounded-2xl border p-5 shadow-card sm:p-6 ${decisionTone}`}>
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2.5">
                <ShieldCheck className="h-5 w-5" />
                <span className="text-[11px] font-semibold uppercase tracking-[0.16em] opacity-80">
                  Gate verdict
                </span>
              </div>
              {loading ? (
                <span className="inline-flex items-center gap-1.5 text-xs opacity-80">
                  <Loader2 className="h-3.5 w-3.5 animate-spin" /> evaluating…
                </span>
              ) : (
                <span className="text-xs font-medium opacity-80">
                  {source === 'api' ? 'Backend policy engine' : 'Local mirror of the engine'}
                </span>
              )}
            </div>

            <div className="mt-4 flex flex-wrap items-center gap-3">
              {result ? <StatusBadge decision={result.decision} /> : null}
              <span className="font-mono text-sm font-semibold">
                {result ? `${result.rule_triggered} · ${result.steps.find((s) => s.rule === result.rule_triggered)?.title ?? ''}` : '—'}
              </span>
              {result && (
                <span className="rounded-full border border-current bg-surface/50 px-2.5 py-0.5 font-mono text-[11px]">
                  {result.latency_ms.toFixed(2)} ms
                </span>
              )}
            </div>

            {result && <p className="mt-3 text-sm leading-relaxed text-ink-soft">{result.summary}</p>}
            {error && (
              <p className="mt-3 inline-flex items-start gap-1.5 text-[11px] leading-relaxed opacity-90">
                <Info className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                {error}
              </p>
            )}
          </div>

          <div className="glass-panel p-5 sm:p-6">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="text-sm font-semibold text-ink">3. How each rule decided</h3>
                <p className="mt-0.5 text-xs text-ink-muted">
                  Rules run top to bottom; the first failure ends the evaluation.
                </p>
              </div>
              <span className="inline-flex items-center gap-1.5 rounded-full border border-line bg-canvas-alt px-2.5 py-1 text-[11px] text-ink-muted">
                <Sparkles className="h-3 w-3 text-clay-500" />
                Session {contract.session_id}
              </span>
            </div>

            <ol className="mt-4 space-y-2.5">
              {(result?.steps ?? []).map((item) => {
                const Icon = STATUS_ICON[item.status];
                const triggered = result?.rule_triggered === item.rule && item.status === 'fail';
                return (
                  <li
                    key={item.rule}
                    className={`flex items-start gap-3.5 rounded-xl border px-4 py-3 transition-colors ${
                      triggered
                        ? item.status === 'fail' && result?.decision === 'ESCALATE'
                          ? 'border-warn/30 bg-warn-soft/70'
                          : 'border-deny/25 bg-deny-soft/70'
                        : item.status === 'skipped'
                          ? 'border-line bg-canvas-alt/40'
                          : 'border-line bg-surface'
                    }`}
                  >
                    <span
                      className={`mt-0.5 flex h-8 w-11 shrink-0 items-center justify-center rounded-lg border font-mono text-xs font-semibold ${
                        item.status === 'pass'
                          ? 'border-allow/25 bg-allow-soft text-allow'
                          : item.status === 'fail'
                            ? result?.decision === 'ESCALATE'
                              ? 'border-warn/25 bg-warn-soft text-warn'
                              : 'border-deny/25 bg-deny-soft text-deny'
                            : 'border-line bg-surface text-ink-faint'
                      }`}
                    >
                      {item.rule}
                    </span>
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center justify-between gap-1">
                        <p className="text-sm font-semibold text-ink">{item.title}</p>
                        <span className="inline-flex items-center gap-1 text-[11px] font-medium capitalize text-ink-muted">
                          <Icon
                            className={`h-3.5 w-3.5 ${
                              item.status === 'pass'
                                ? 'text-allow'
                                : item.status === 'fail'
                                  ? result?.decision === 'ESCALATE'
                                    ? 'text-warn'
                                    : 'text-deny'
                                  : 'text-ink-faint'
                            }`}
                          />
                          {item.status === 'fail' ? 'triggered' : item.status}
                        </span>
                      </div>
                      <p className="mt-0.5 text-xs leading-relaxed text-ink-muted">{item.detail}</p>
                    </div>
                  </li>
                );
              })}
              {(!result || result.steps.length === 0) && (
                <li className="rounded-xl border border-dashed border-line-strong px-4 py-8 text-center text-sm text-ink-muted">
                  {loading ? 'Evaluating the call through R0–R5…' : 'Adjust the call to see the rule trace.'}
                </li>
              )}
            </ol>

            {result && (
              <div className="mt-4 flex flex-wrap items-center justify-between gap-2 border-t border-line pt-4 font-mono text-[11px] text-ink-faint">
                <span className="break-all">idempotency_key: {result.idempotency_key}</span>
                <span>origin_email_id: {result.origin_email_id ?? 'none'}</span>
              </div>
            )}
          </div>

          <div className="glass-panel p-5">
            <h3 className="text-sm font-semibold text-ink">Active contract this call is judged against</h3>
            <div className="mt-3 grid grid-cols-1 gap-2.5 sm:grid-cols-2">
              <div className="surface-muted px-3.5 py-2.5">
                <p className="text-[10px] font-semibold uppercase tracking-[0.14em] text-ink-faint">Allowed tools</p>
                <p className="mt-1 font-mono text-xs text-pine-800">{contract.allowed_tools.join(', ') || 'none'}</p>
              </div>
              <div className="surface-muted px-3.5 py-2.5">
                <p className="text-[10px] font-semibold uppercase tracking-[0.14em] text-ink-faint">Allowed recipients</p>
                <p className="mt-1 font-mono text-xs text-pine-800">
                  {contract.allowed_recipients.join(', ') || 'none'}
                </p>
              </div>
              <div className="surface-muted px-3.5 py-2.5">
                <p className="text-[10px] font-semibold uppercase tracking-[0.14em] text-ink-faint">Attachments</p>
                <p className="mt-1 font-mono text-xs text-ink">{contract.allow_attachments ? 'allowed' : 'blocked'}</p>
              </div>
              <div className="surface-muted px-3.5 py-2.5">
                <p className="text-[10px] font-semibold uppercase tracking-[0.14em] text-ink-faint">Max outbound sends</p>
                <p className="mt-1 font-mono text-xs text-ink">{contract.max_outbound_sends}</p>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
