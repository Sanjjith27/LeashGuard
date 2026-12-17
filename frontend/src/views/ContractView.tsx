import { useState } from 'react';
import { Sparkles, AlertCircle, CheckCircle2 } from 'lucide-react';
import ContractEditor from '../components/ContractEditor';
import { compileContract, type IntentContract } from '../lib/api';

interface ContractViewProps {
  contract: IntentContract;
  onChange: (next: IntentContract) => void;
}

export default function ContractView({ contract, onChange }: ContractViewProps) {
  const [prompt, setPrompt] = useState(contract.user_prompt);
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

      <ContractEditor contract={contract} onChange={onChange} />
    </section>
  );
}
