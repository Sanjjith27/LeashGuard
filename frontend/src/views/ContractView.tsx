import { useState } from 'react';
import { Sparkles, AlertCircle, CheckCircle2 } from 'lucide-react';
import { compileContract, type IntentContract } from '../lib/api';

const AVAILABLE_TOOLS = ['read_email', 'search_emails', 'send_email'] as const;

interface ContractViewProps {
  contract: IntentContract;
  onChange: (next: IntentContract) => void;
}

export default function ContractView({ contract, onChange }: ContractViewProps) {
  const [prompt, setPrompt] = useState(contract.user_prompt);
  const [recipientsInput, setRecipientsInput] = useState(contract.allowed_recipients.join(', '));
  const [compiling, setCompiling] = useState(false);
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
      setRecipientsInput(res.data.allowed_recipients.join(', '));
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

  function toggleTool(tool: string) {
    const exists = contract.allowed_tools.includes(tool);
    const nextTools = exists
      ? contract.allowed_tools.filter((t) => t !== tool)
      : [...contract.allowed_tools, tool];
    onChange({ ...contract, allowed_tools: nextTools });
  }

  function handleRecipientsBlur() {
    const parsed = recipientsInput
      .split(',')
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);
    onChange({ ...contract, allowed_recipients: Array.from(new Set(parsed)) });
  }

  return (
    <section className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold text-arctic-shell">Capability Contract</h1>
        <p className="text-sm text-slate-600">
          Compiled once from the trusted user prompt before any untrusted email is read.
        </p>
      </div>

      <form
        onSubmit={(e) => void handleCompile(e)}
        className="bg-arctic-tint border border-arctic-accent rounded-lg p-5 space-y-4"
      >
        <label className="block space-y-1.5">
          <span className="text-xs font-semibold uppercase tracking-wider text-arctic-shell">
            Trusted User Prompt
          </span>
          <textarea
            rows={3}
            value={prompt}
            onChange={(e) => setPrompt(e.target.value)}
            placeholder="Summarize unread emails from finance@company.com and send a status update to manager@company.com"
            className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:outline-none focus:ring-2 focus:ring-arctic-highlight"
          />
        </label>

        <div className="flex items-center justify-between gap-4">
          <span className="text-xs font-mono text-slate-500">Session: {contract.session_id}</span>
          <button
            type="submit"
            disabled={compiling || !prompt.trim()}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-md text-sm font-medium text-white bg-arctic-accent hover:bg-arctic-highlight disabled:opacity-50 disabled:cursor-not-allowed transition-colors"
          >
            <Sparkles className="w-4 h-4" />
            {compiling ? 'Compiling...' : 'Compile Contract'}
          </button>
        </div>
      </form>

      {notice && (
        <div
          className={`flex items-center gap-2.5 p-3.5 rounded-lg border text-sm ${
            notice.kind === 'ok'
              ? 'bg-emerald-50 border-semantic-allow/40 text-semantic-allow'
              : notice.kind === 'warn'
                ? 'bg-arctic-tint border-arctic-accent/40 text-arctic-shell'
                : 'bg-red-50 border-semantic-deny/40 text-semantic-deny'
          }`}
        >
          {notice.kind === 'ok' ? (
            <CheckCircle2 className="w-4 h-4 shrink-0" />
          ) : (
            <AlertCircle className="w-4 h-4 shrink-0" />
          )}
          <span>{notice.text}</span>
        </div>
      )}

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div className="bg-white border border-slate-200 rounded-lg p-5 space-y-3">
          <h2 className="text-sm font-semibold text-arctic-shell">Allowed Tools</h2>
          <div className="space-y-2">
            {AVAILABLE_TOOLS.map((tool) => {
              const checked = contract.allowed_tools.includes(tool);
              return (
                <label key={tool} className="flex items-center gap-2.5 text-sm cursor-pointer">
                  <input
                    type="checkbox"
                    checked={checked}
                    onChange={() => toggleTool(tool)}
                    className="rounded border-slate-300 text-arctic-accent focus:ring-arctic-highlight"
                  />
                  <span className="font-mono text-xs text-slate-800">{tool}</span>
                </label>
              );
            })}
          </div>
        </div>

        <div className="bg-white border border-slate-200 rounded-lg p-5 space-y-4">
          <label className="block space-y-1">
            <span className="text-sm font-semibold text-arctic-shell">Allowed Recipients</span>
            <input
              type="text"
              value={recipientsInput}
              onChange={(e) => setRecipientsInput(e.target.value)}
              onBlur={handleRecipientsBlur}
              placeholder="manager@company.com, alice@company.com"
              className="w-full rounded-md border border-slate-300 px-3 py-1.5 text-sm font-mono focus:outline-none focus:ring-2 focus:ring-arctic-highlight"
            />
          </label>

          <div className="flex items-center justify-between gap-4">
            <label className="flex items-center gap-2 text-sm cursor-pointer">
              <input
                type="checkbox"
                checked={contract.allow_attachments}
                onChange={(e) => onChange({ ...contract, allow_attachments: e.target.checked })}
                className="rounded border-slate-300 text-arctic-accent focus:ring-arctic-highlight"
              />
              <span>Allow attachments</span>
            </label>

            <label className="flex items-center gap-2 text-sm">
              <span className="text-slate-600">Max sends:</span>
              <input
                type="number"
                min={0}
                max={100}
                value={contract.max_outbound_sends}
                onChange={(e) =>
                  onChange({ ...contract, max_outbound_sends: Math.max(0, Number(e.target.value) || 0) })
                }
                className="w-20 rounded-md border border-slate-300 px-2 py-1 text-sm text-right"
              />
            </label>
          </div>
        </div>
      </div>
    </section>
  );
}
