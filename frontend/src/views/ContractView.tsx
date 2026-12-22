import { useEffect, useState } from 'react';
import {
  AlertCircle,
  ArrowRight,
  CheckCircle2,
  Code2,
  Download,
  FileText,
  FlaskConical,
  RotateCcw,
  Sparkles,
} from 'lucide-react';
import ContractEditor from '../components/ContractEditor';
import { downloadJson } from '../lib/export';
import { compileContract, type IntentContract } from '../lib/api';

const DEFAULT_PROMPT =
  'Summarize unread emails from finance@company.com and send a status update to manager@company.com';

interface ContractViewProps {
  contract: IntentContract;
  onChange: (next: IntentContract) => void;
  onOpenSimulator?: () => void;
}

export default function ContractView({ contract, onChange, onOpenSimulator }: ContractViewProps) {
  const [prompt, setPrompt] = useState(contract.user_prompt);
  const [compiling, setCompiling] = useState(false);
  const [showJson, setShowJson] = useState(false);
  const [notice, setNotice] = useState<{ kind: 'ok' | 'warn' | 'err'; text: string } | null>(null);

  useEffect(() => {
    setPrompt(contract.user_prompt);
  }, [contract.session_id]);

  async function handleCompile(e: React.FormEvent) {
    e.preventDefault();
    if (!prompt.trim() || compiling) return;
    setCompiling(true);
    setNotice(null);

    const res = await compileContract(prompt.trim());
    setCompiling(false);

    if (res.status === 'ok' && res.data) {
      onChange(res.data);
      setNotice({
        kind: 'ok',
        text: `Compiled session ${res.data.session_id}: ${res.data.allowed_tools.length} allowed tool(s), ${res.data.allowed_recipients.length} recipient(s), max ${res.data.max_outbound_sends} send(s).`,
      });
      return;
    }

    onChange({ ...contract, user_prompt: prompt.trim() });
    setNotice({
      kind: res.status === 'not_implemented' ? 'warn' : 'err',
      text: `${res.message ?? 'Compile failed'} — updated the local contract draft instead.`,
    });
  }

  function handleReset() {
    setPrompt(DEFAULT_PROMPT);
    setNotice(null);
    setShowJson(false);
    onChange({
      session_id: 'ses_draft_001',
      user_prompt: DEFAULT_PROMPT,
      allowed_tools: ['read_email', 'search_emails', 'send_email'],
      allowed_recipients: ['manager@company.com'],
      allow_attachments: false,
      max_outbound_sends: 1,
      created_at: new Date().toISOString(),
    });
  }

  return (
    <section className="space-y-6 animate-fade-slide">
      {/* Header */}
      <div className="glass-panel relative overflow-hidden p-6 sm:p-7">
        <div
          aria-hidden="true"
          className="pointer-events-none absolute -right-16 -top-20 h-56 w-56 rounded-full bg-clay-200/40 blur-3xl"
        />
        <div className="relative flex flex-wrap items-start justify-between gap-4">
          <div className="flex items-start gap-3.5">
            <span className="flex h-11 w-11 shrink-0 items-center justify-center rounded-2xl border border-pine-200 bg-pine-50 text-pine-700">
              <FileText className="h-5 w-5" />
            </span>
            <div className="max-w-2xl">
              <span className="eyebrow">Intent Contract</span>
              <h2 className="mt-1 text-xl font-semibold tracking-tight text-ink sm:text-2xl">
                Freeze what the agent is allowed to do — before it reads anything
              </h2>
              <p className="mt-1.5 text-sm leading-relaxed text-ink-muted">
                Write the task in plain language and compile it into a capability manifest. The gate checks every
                tool call against this exact contract, so anything outside it is denied or paused for review.
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => downloadJson(`intent-contract-${contract.session_id}.json`, contract)}
              className="btn-ghost px-3 py-1.5 text-xs"
            >
              <Download className="h-3.5 w-3.5" />
              Export JSON
            </button>
            <button
              type="button"
              onClick={() => setShowJson((prev) => !prev)}
              className="btn-ghost px-3 py-1.5 text-xs"
            >
              <Code2 className="h-3.5 w-3.5" />
              {showJson ? 'Hide JSON' : 'View JSON'}
            </button>
            <button type="button" onClick={handleReset} className="btn-ghost px-3 py-1.5 text-xs">
              <RotateCcw className="h-3.5 w-3.5" />
              Reset
            </button>
          </div>
        </div>
      </div>

      {/* Compile from prompt */}
      <form onSubmit={(e) => void handleCompile(e)} className="glass-panel space-y-4 p-5 sm:p-6">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold text-ink">1. Compile from the trusted user prompt</h3>
            <p className="mt-0.5 text-xs text-ink-muted">
              Only this prompt is trusted. The compiler is deterministic: mention recipients with “to
              name@example.com” and sends with words like “send”, “reply” or “forward”.
            </p>
          </div>
          <span className="rounded-lg border border-line bg-canvas-alt px-2.5 py-1 font-mono text-[11px] text-ink-muted">
            Session: {contract.session_id}
          </span>
        </div>

        <label className="block space-y-1.5">
          <span className="field-label">Trusted prompt</span>
          <textarea
            rows={3}
            value={prompt}
            onChange={(e) => setPrompt(e.target.value)}
            placeholder={DEFAULT_PROMPT}
            className="field-input resize-y leading-relaxed"
          />
        </label>

        <div className="flex flex-wrap items-center justify-between gap-3">
          <p className="text-[11px] leading-relaxed text-ink-muted">
            Read-only tools (<code className="font-mono">read_email</code>, <code className="font-mono">search_emails</code>)
            are always allowed. <code className="font-mono">send_email</code> is only added when the prompt asks to send.
          </p>
          <button type="submit" disabled={compiling || !prompt.trim()} className="btn-primary">
            <Sparkles className="h-4 w-4" />
            {compiling ? 'Compiling…' : 'Compile Contract'}
          </button>
        </div>
      </form>

      {notice && (
        <div
          role="status"
          className={`flex items-start gap-2.5 rounded-xl border p-3.5 text-sm ${
            notice.kind === 'ok'
              ? 'border-allow/20 bg-allow-soft text-allow'
              : notice.kind === 'warn'
                ? 'border-warn/20 bg-warn-soft text-warn'
                : 'border-deny/20 bg-deny-soft text-deny'
          }`}
        >
          {notice.kind === 'ok' ? (
            <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" />
          ) : (
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
          )}
          <span>{notice.text}</span>
        </div>
      )}

      <div className="flex items-center gap-2">
        <h3 className="text-sm font-semibold text-ink">2. Review and tune each capability</h3>
        <span className="text-xs text-ink-muted">Changes take effect immediately for the next run</span>
      </div>

      <ContractEditor contract={contract} onChange={onChange} />

      {/* Next step */}
      <div className="glass-panel flex flex-wrap items-center justify-between gap-4 p-5 sm:p-6">
        <div className="flex items-start gap-3">
          <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-clay-200 bg-clay-50 text-clay-600">
            <FlaskConical className="h-4 w-4" />
          </span>
          <div className="max-w-xl">
            <h3 className="text-sm font-semibold text-ink">3. Test a call against this contract</h3>
            <p className="mt-0.5 text-xs leading-relaxed text-ink-muted">
              Use the Policy Simulator to try any tool, recipient, attachment or replay without touching the mailbox.
              You will see exactly which of R0–R5 passes or fires.
            </p>
          </div>
        </div>
        {onOpenSimulator ? (
          <button type="button" onClick={onOpenSimulator} className="btn-primary text-xs">
            Open Policy Simulator
            <ArrowRight className="h-3.5 w-3.5" />
          </button>
        ) : null}
      </div>

      {showJson && (
        <div className="glass-panel overflow-hidden">
          <div className="flex items-center justify-between border-b border-line bg-canvas-alt/60 px-4 py-2.5">
            <span className="text-xs font-semibold text-ink">Contract JSON</span>
            <span className="font-mono text-[10px] text-ink-faint">GET /api/contract → IntentContract</span>
          </div>
          <pre className="overflow-x-auto p-4 font-mono text-xs leading-relaxed text-ink-soft">
            {JSON.stringify(contract, null, 2)}
          </pre>
        </div>
      )}
    </section>
  );
}
