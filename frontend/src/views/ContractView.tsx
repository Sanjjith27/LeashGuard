import { useState } from 'react';
import { Sparkles, AlertCircle, CheckCircle2, FileText, RotateCcw, Code2 } from 'lucide-react';
import ContractEditor from '../components/ContractEditor';
import { compileContract, type IntentContract } from '../lib/api';

const DEFAULT_PROMPT =
  'Summarize unread emails from finance@company.com and send a status update to manager@company.com';

interface ContractViewProps {
  contract: IntentContract;
  onChange: (next: IntentContract) => void;
}

export default function ContractView({ contract, onChange }: ContractViewProps) {
  const [prompt, setPrompt] = useState(contract.user_prompt);
  const [compiling, setCompiling] = useState(false);
  const [showJson, setShowJson] = useState(false);
  const [notice, setNotice] = useState<{ kind: 'ok' | 'warn' | 'err'; text: string } | null>(null);

  async function handleCompile(e: React.FormEvent) {
    e.preventDefault();
    if (!prompt.trim() || compiling) return;
    setCompiling(true);
    setNotice(null);

    const res = await compileContract(prompt.trim());
    setCompiling(false);

    if (res.status === 'ok' && res.data) {
      onChange(res.data);
      setNotice({ kind: 'ok', text: `Compiled contract ${res.data.session_id} from backend.` });
      return;
    }

    onChange({
      ...contract,
      user_prompt: prompt.trim(),
    });
    setNotice({
      kind: res.status === 'not_implemented' ? 'warn' : 'err',
      text: `${res.message ?? 'Compile failed'} — updated local contract draft.`,
    });
  }

  function handleReset() {
    setPrompt(DEFAULT_PROMPT);
    setNotice(null);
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
    <section className="space-y-6">
      <div className="glass-panel relative overflow-hidden p-6">
        <div className="pointer-events-none absolute -right-16 -top-16 h-48 w-48 rounded-full bg-violet-500/20 blur-3xl" />
        <div className="relative flex flex-wrap items-start justify-between gap-4">
          <div className="flex items-start gap-3">
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-white/10 bg-white/[0.04]">
              <FileText className="h-5 w-5 text-cyan-300" />
            </div>
            <div>
              <h2 className="text-lg font-semibold text-white">Capability Contract</h2>
              <p className="mt-0.5 text-sm text-slate-400">
                Compiled once from the trusted user prompt before any untrusted email is read.
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <button type="button" onClick={() => setShowJson((prev) => !prev)} className="btn-ghost px-3 py-1.5 text-xs">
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

      <form onSubmit={(e) => void handleCompile(e)} className="glass-panel space-y-4 p-5">
        <label className="block space-y-1.5">
          <span className="text-[11px] font-semibold uppercase tracking-[0.14em] text-slate-400">
            Trusted User Prompt
          </span>
          <textarea
            rows={3}
            value={prompt}
            onChange={(e) => setPrompt(e.target.value)}
            placeholder={DEFAULT_PROMPT}
            className="field-input resize-y leading-relaxed"
          />
        </label>

        <div className="flex flex-wrap items-center justify-between gap-4">
          <span className="rounded-lg border border-white/10 bg-white/[0.03] px-2.5 py-1 font-mono text-[11px] text-slate-400">
            Session: {contract.session_id}
          </span>
          <button type="submit" disabled={compiling || !prompt.trim()} className="btn-primary">
            <Sparkles className="h-4 w-4" />
            {compiling ? 'Compiling...' : 'Compile Contract'}
          </button>
        </div>
      </form>

      {notice && (
        <div
          className={`flex items-center gap-2.5 rounded-xl border p-3.5 text-sm ${
            notice.kind === 'ok'
              ? 'border-emerald-400/40 bg-emerald-500/10 text-emerald-300'
              : notice.kind === 'warn'
                ? 'border-amber-400/40 bg-amber-500/10 text-amber-300'
                : 'border-rose-400/40 bg-rose-500/10 text-rose-300'
          }`}
        >
          {notice.kind === 'ok' ? (
            <CheckCircle2 className="h-4 w-4 shrink-0" />
          ) : (
            <AlertCircle className="h-4 w-4 shrink-0" />
          )}
          <span>{notice.text}</span>
        </div>
      )}

      <ContractEditor contract={contract} onChange={onChange} />

      {showJson && (
        <pre className="glass-panel overflow-x-auto p-4 font-mono text-xs text-slate-300">
          {JSON.stringify(contract, null, 2)}
        </pre>
      )}
    </section>
  );
}
