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
    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
      <div className="bg-white border border-slate-200 rounded-lg p-5 space-y-3">
        <h2 className="text-sm font-semibold text-arctic-shell">Allowed Tools</h2>
        <div className="space-y-2">
          {AVAILABLE_TOOLS.map((tool) => (
            <label key={tool} className="flex items-center gap-2.5 text-sm cursor-pointer">
              <input
                type="checkbox"
                checked={contract.allowed_tools.includes(tool)}
                onChange={() => toggleTool(tool)}
                className="rounded border-slate-300 text-arctic-accent focus:ring-arctic-highlight"
              />
              <span className="font-mono text-xs text-slate-800">{tool}</span>
            </label>
          ))}
        </div>
      </div>

      <div className="bg-white border border-slate-200 rounded-lg p-5 space-y-4">
        <label className="block space-y-1">
          <span className="text-sm font-semibold text-arctic-shell">Allowed Recipients</span>
          <input
            type="text"
            value={recipientsInput}
            onChange={(e) => setRecipientsInput(e.target.value)}
            onBlur={commitRecipients}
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
  );
}
