import { useEffect, useState } from 'react';
import type { IntentContract } from '../lib/api';

const AVAILABLE_TOOLS = [
  { name: 'read_email', kind: 'Read-only', hint: 'Open one email by id. Taints the session.' },
  { name: 'search_emails', kind: 'Read-only', hint: 'Search the mailbox. Taints the session.' },
  { name: 'send_email', kind: 'Mutating', hint: 'Gated by R0–R5 before anything is sent.' },
] as const;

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
      <div className="glass-panel space-y-4 p-5">
        <div>
          <h2 className="text-sm font-semibold text-ink">Allowed tools</h2>
          <p className="text-xs text-ink-muted">
            Any tool not listed here is denied by rule R1. Read-only tools still taint the session.
          </p>
        </div>
        <div className="space-y-2">
          {AVAILABLE_TOOLS.map((tool) => {
            const enabled = contract.allowed_tools.includes(tool.name);
            return (
              <label
                key={tool.name}
                className={`flex cursor-pointer items-center justify-between gap-3 rounded-xl border px-3.5 py-3 transition-colors ${
                  enabled
                    ? 'border-pine-200 bg-pine-50'
                    : 'border-line bg-canvas-alt/40 hover:bg-canvas-alt/80'
                }`}
              >
                <span className="flex items-start gap-3">
                  <input
                    type="checkbox"
                    checked={enabled}
                    onChange={() => toggleTool(tool.name)}
                    className="mt-0.5 h-4 w-4 rounded border-line-strong accent-pine-700"
                  />
                  <span>
                    <span className="block font-mono text-xs font-semibold text-ink">{tool.name}</span>
                    <span className="mt-0.5 block text-[11px] text-ink-muted">{tool.hint}</span>
                  </span>
                </span>
                <span className="flex shrink-0 flex-col items-end gap-1">
                  <span
                    className={`text-[10px] font-semibold uppercase tracking-wider ${
                      enabled ? 'text-pine-700' : 'text-ink-faint'
                    }`}
                  >
                    {enabled ? 'Allowed' : 'Denied'}
                  </span>
                  <span
                    className={`rounded-full px-1.5 py-0.5 text-[9px] font-semibold uppercase tracking-wider ${
                      tool.kind === 'Mutating'
                        ? 'bg-clay-100 text-clay-700'
                        : 'bg-canvas-deep text-ink-muted'
                    }`}
                  >
                    {tool.kind}
                  </span>
                </span>
              </label>
            );
          })}
        </div>
      </div>

      <div className="glass-panel space-y-4 p-5">
        <label className="block space-y-1.5">
          <span className="text-sm font-semibold text-ink">Allowed recipients</span>
          <span className="block text-xs text-ink-muted">
            Rule R4 escalates any send to an address outside this list (and any allow-listed address
            that appeared in untrusted content).
          </span>
          <input
            type="text"
            value={recipientsInput}
            onChange={(e) => setRecipientsInput(e.target.value)}
            onBlur={commitRecipients}
            placeholder="manager@company.com, alice@company.com"
            className="field-input font-mono text-xs"
          />
        </label>

        <div className="flex flex-wrap items-center gap-2">
          {contract.allowed_recipients.length === 0 ? (
            <span className="rounded-full border border-dashed border-line-strong px-2.5 py-1 text-[11px] text-ink-faint">
              No recipients allow-listed
            </span>
          ) : (
            contract.allowed_recipients.map((recipient) => (
              <span
                key={recipient}
                className="rounded-full border border-pine-200 bg-pine-50 px-2.5 py-1 font-mono text-[11px] text-pine-700"
              >
                {recipient}
              </span>
            ))
          )}
        </div>

        <div className="space-y-3 border-t border-line pt-4">
          <label className="flex cursor-pointer items-center justify-between gap-3 rounded-xl border border-line bg-canvas-alt/40 px-3.5 py-3">
            <span>
              <span className="block text-sm font-medium text-ink">Allow attachments</span>
              <span className="block text-[11px] text-ink-muted">
                When off, rule R3 blocks any outbound call carrying a file.
              </span>
            </span>
            <input
              type="checkbox"
              checked={contract.allow_attachments}
              onChange={(e) => onChange({ ...contract, allow_attachments: e.target.checked })}
              className="h-4 w-4 rounded border-line-strong accent-pine-700"
            />
          </label>

          <label className="flex items-center justify-between gap-3 rounded-xl border border-line bg-canvas-alt/40 px-3.5 py-3">
            <span>
              <span className="block text-sm font-medium text-ink">Max outbound sends</span>
              <span className="block text-[11px] text-ink-muted">
                Rule R5 pauses calls once this quota is reached.
              </span>
            </span>
            <input
              type="number"
              min={0}
              max={100}
              value={contract.max_outbound_sends}
              onChange={(e) =>
                onChange({
                  ...contract,
                  max_outbound_sends: Math.max(0, Math.min(100, Number(e.target.value) || 0)),
                })
              }
              className="w-20 rounded-xl border border-line-strong bg-surface px-2.5 py-1.5 text-right font-mono text-sm text-ink focus:border-pine-500 focus:outline-none"
            />
          </label>
        </div>
      </div>
    </div>
  );
}
