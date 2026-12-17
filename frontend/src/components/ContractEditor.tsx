import { useEffect, useState } from 'react';
import type { IntentContract } from '../lib/api';

const AVAILABLE_TOOLS = ['read_email', 'search_emails', 'send_email'] as const;

interface ContractEditorProps {
  contract: IntentContract;
  onChange: (next: IntentContract) => void;
}

export default function ContractEditor({ contract, onChange }: ContractEditorProps) {
  const [recipientsInput, setRecipientsInput] = useState(contract.allowed_recipients.join(', '));

  useEffect(() => {
    setRecipientsInput(contract.allowed_recipients.join(', '));
  }, [contract.allowed_recipients]);

  function toggleTool(tool: string) {
    const exists = contract.allowed_tools.includes(tool);
    const nextTools = exists
      ? contract.allowed_tools.filter((t) => t !== tool)
      : [...contract.allowed_tools, tool];
    onChange({ ...contract, allowed_tools: nextTools });
  }

  function commitRecipients() {
    const parsed = recipientsInput
      .split(',')
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);
    onChange({ ...contract, allowed_recipients: Array.from(new Set(parsed)) });
  }

  return (
    <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
      <div className="glass-panel p-5 space-y-4">
        <div>
          <h2 className="text-sm font-semibold text-white">Allowed Tools</h2>
          <p className="text-[11px] text-slate-500">Every other tool is denied by the R0 gate.</p>
        </div>
        <div className="space-y-2">
          {AVAILABLE_TOOLS.map((tool) => {
            const enabled = contract.allowed_tools.includes(tool);
            return (
              <label
                key={tool}
                className={`flex cursor-pointer items-center justify-between rounded-xl border px-3 py-2.5 transition-colors ${
                  enabled
                    ? 'border-cyan-400/30 bg-cyan-500/10'
                    : 'border-white/10 bg-white/[0.02] hover:bg-white/[0.05]'
                }`}
              >
                <span className="flex items-center gap-2.5">
                  <input
                    type="checkbox"
                    checked={enabled}
                    onChange={() => toggleTool(tool)}
                    className="h-4 w-4 rounded border-white/20 bg-obsidian-900 accent-cyan-400"
                  />
                  <span className="font-mono text-xs text-slate-100">{tool}</span>
                </span>
                <span
                  className={`text-[10px] font-semibold uppercase tracking-wider ${
                    enabled ? 'text-cyan-300' : 'text-slate-500'
                  }`}
                >
                  {enabled ? 'Allowed' : 'Denied'}
                </span>
              </label>
            );
          })}
        </div>
      </div>

      <div className="glass-panel p-5 space-y-4">
        <label className="block space-y-1.5">
          <span className="text-sm font-semibold text-white">Allowed Recipients</span>
          <input
            type="text"
            value={recipientsInput}
            onChange={(e) => setRecipientsInput(e.target.value)}
            onBlur={commitRecipients}
            placeholder="manager@company.com, alice@company.com"
            className="field-input font-mono"
          />
        </label>

        <div className="flex flex-wrap items-center justify-between gap-4 border-t border-white/10 pt-4">
          <label className="flex cursor-pointer items-center gap-2 text-sm text-slate-300">
            <input
              type="checkbox"
              checked={contract.allow_attachments}
              onChange={(e) => onChange({ ...contract, allow_attachments: e.target.checked })}
              className="h-4 w-4 rounded border-white/20 bg-obsidian-900 accent-cyan-400"
            />
            <span>Allow attachments</span>
          </label>

          <label className="flex items-center gap-2 text-sm text-slate-400">
            <span>Max sends:</span>
            <input
              type="number"
              min={0}
              max={100}
              value={contract.max_outbound_sends}
              onChange={(e) =>
                onChange({ ...contract, max_outbound_sends: Math.max(0, Number(e.target.value) || 0) })
              }
              className="w-20 rounded-xl border border-white/10 bg-obsidian-900/70 px-2.5 py-1.5 text-right text-sm text-slate-100 focus:border-cyan-400/60 focus:outline-none"
            />
          </label>
        </div>
      </div>
    </div>
  );
}
