import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertCircle,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  Download,
  FileJson,
  Loader2,
  RefreshCw,
  Search,
  ShieldAlert,
  Terminal,
} from 'lucide-react';
import PassportChip from '../components/PassportChip';
import StatusBadge from '../components/StatusBadge';
import {
  auditExportUrl,
  downloadAuthenticatedAuditExport,
  fetchAuditLog,
  verifyAuditChain,
  type AuditResponse,
  type ToolCallAudit,
} from '../lib/api';
import { formatDateTime, formatMs, ruleLabel } from '../lib/format';

interface AuditLogViewProps {
  onOpenSandbox?: () => void;
}

const PAGE_SIZE = 50;

const DECISIONS = ['ALLOW', 'ESCALATE', 'DENY', 'DENY_DUPLICATE'];
const TOOLS = ['send_email', 'read_email', 'search_emails'];
const RULES = ['R0', 'R1', 'R2', 'R3', 'R4', 'R5', 'FIREWALL_DISABLED', 'HITL_APPROVED', 'HITL_REJECTED'];

export default function AuditLogView({ onOpenSandbox }: AuditLogViewProps) {
  const [data, setData] = useState<AuditResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [decision, setDecision] = useState('');
  const [toolName, setToolName] = useState('');
  const [rule, setRule] = useState('');
  const [search, setSearch] = useState('');
  const [debouncedSearch, setDebouncedSearch] = useState('');
  const [offset, setOffset] = useState(0);
  const [expanded, setExpanded] = useState<string | null>(null);
  const [chainStatus, setChainStatus] = useState<string | null>(null);
  const [chainValid, setChainValid] = useState<boolean | null>(null);

  async function handleVerifyChain() {
    setChainStatus('Verifying hash chain…');
    const res = await verifyAuditChain();
    if (res.status === 'ok' && res.data) {
      setChainValid(res.data.valid);
      setChainStatus(
        res.data.valid
          ? `Integrity verified across ${res.data.checked} chained audit row(s).`
          : `Integrity failure detected (${res.data.broken_at.length} break(s)).`
      );
    } else {
      setChainValid(false);
      setChainStatus(res.message ?? 'Could not verify audit chain.');
    }
  }

  async function handleAuthenticatedExport(format: 'csv' | 'json') {
    const res = await downloadAuthenticatedAuditExport(format, filters);
    if (res.status === 'error') {
      setError(res.message ?? 'Export failed.');
    }
  }

  useEffect(() => {
    const timer = window.setTimeout(() => {
      setDebouncedSearch(search.trim());
      setOffset(0);
    }, 220);
    return () => window.clearTimeout(timer);
  }, [search]);

  const filters = useMemo(
    () => ({
      decision: decision || undefined,
      tool_name: toolName || undefined,
      rule: rule || undefined,
      q: debouncedSearch || undefined,
    }),
    [decision, toolName, rule, debouncedSearch]
  );

  const load = useCallback(async () => {
    setLoading(true);
    const res = await fetchAuditLog({ ...filters, limit: PAGE_SIZE, offset });
    setLoading(false);
    if (res.status === 'ok' && res.data) {
      setData(res.data);
      setError(null);
    } else {
      setError(res.message ?? 'Could not load the audit log.');
    }
  }, [filters, offset]);

  useEffect(() => {
    void load();
  }, [load]);

  function resetFilters() {
    setDecision('');
    setToolName('');
    setRule('');
    setSearch('');
    setOffset(0);
  }

  const stats = data?.stats;
  const entries = data?.entries ?? [];
  const total = data?.total ?? 0;
  const denyCount = (stats?.decisions.DENY ?? 0) + (stats?.decisions.DENY_DUPLICATE ?? 0);
  const hasFilters = Boolean(decision || toolName || rule || debouncedSearch);

  return (
    <section className="space-y-6 animate-fade-slide">
      <div className="glass-panel relative overflow-hidden p-6 sm:p-7">
        <div
          aria-hidden="true"
          className="pointer-events-none absolute -right-16 -top-20 h-56 w-56 rounded-full bg-clay-200/40 blur-3xl"
        />
        <div className="relative flex flex-wrap items-start justify-between gap-5">
          <div className="flex items-start gap-3.5">
            <span className="flex h-11 w-11 shrink-0 items-center justify-center rounded-2xl border border-clay-200 bg-clay-50 text-clay-600">
              <ShieldAlert className="h-5 w-5" />
            </span>
            <div className="max-w-2xl">
              <span className="eyebrow">Audit Log</span>
              <h2 className="mt-1 text-xl font-semibold tracking-tight text-ink sm:text-2xl">
                Every decision the gate ever made, searchable and exportable
              </h2>
              <p className="mt-1.5 text-sm leading-relaxed text-ink-muted">
                Rows are append-only and written by the proxy for each tool call — including calls that were denied
                or paused. Filter by verdict, rule, tool or free text, then export exactly what you see.
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => void handleVerifyChain()}
              className="btn-ghost px-3.5 py-2 text-xs"
              title="Verify SHA-256 hash-chain continuity across audit rows"
            >
              Verify Chain
            </button>
            <a
              href={auditExportUrl('csv', filters)}
              download
              onClick={(e) => {
                e.preventDefault();
                void handleAuthenticatedExport('csv');
              }}
              className="btn-ghost px-3.5 py-2 text-xs"
              title="Download the filtered audit trail as CSV"
            >
              <Download className="h-3.5 w-3.5" />
              Export CSV
            </a>
            <a
              href={auditExportUrl('json', filters)}
              download
              onClick={(e) => {
                e.preventDefault();
                void handleAuthenticatedExport('json');
              }}
              className="btn-ghost px-3.5 py-2 text-xs"
              title="Download the filtered audit trail as JSON"
            >
              <FileJson className="h-3.5 w-3.5" />
              Export JSON
            </a>
            <button
              type="button"
              onClick={() => void load()}
              disabled={loading}
              className="btn-primary px-3.5 py-2 text-xs"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
              Refresh
            </button>
          </div>
        </div>
      </div>

      {/* Stats */}
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-5">
        {[
          { label: 'Total decisions', value: stats ? stats.total : '—', tone: 'text-ink' },
          { label: 'Allowed', value: stats ? (stats.decisions.ALLOW ?? 0) : '—', tone: 'text-allow' },
          { label: 'Escalated (HITL)', value: stats ? (stats.decisions.ESCALATE ?? 0) : '—', tone: 'text-warn' },
          {
            label: 'Denied + replay',
            value: stats ? denyCount : '—',
            tone: 'text-deny',
          },
          { label: 'Avg gate latency', value: stats ? formatMs(stats.avg_latency_ms) : '—', tone: 'text-pine-700' },
        ].map((card) => (
          <div key={card.label} className="glass-panel px-5 py-4">
            <p className="text-[10px] font-semibold uppercase tracking-[0.14em] text-ink-faint">{card.label}</p>
            <p className={`mt-2 text-2xl font-semibold tracking-tight ${card.tone}`}>{card.value}</p>
          </div>
        ))}
      </div>

      {/* Filters */}
      <div className="glass-panel p-5">
        <div className="grid grid-cols-1 gap-3 md:grid-cols-12">
          <label className="block space-y-1.5 md:col-span-5">
            <span className="field-label">Search arguments, tool or session</span>
            <div className="relative">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-ink-faint" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="attacker@external.test"
                className="field-input pl-9 text-xs"
              />
            </div>
          </label>
          <label className="block space-y-1.5 md:col-span-2">
            <span className="field-label">Decision</span>
            <select
              value={decision}
              onChange={(e) => {
                setDecision(e.target.value);
                setOffset(0);
              }}
              className="field-input text-xs"
            >
              <option value="">All verdicts</option>
              {DECISIONS.map((item) => (
                <option key={item} value={item}>
                  {item}
                </option>
              ))}
            </select>
          </label>
          <label className="block space-y-1.5 md:col-span-2">
            <span className="field-label">Tool</span>
            <select
              value={toolName}
              onChange={(e) => {
                setToolName(e.target.value);
                setOffset(0);
              }}
              className="field-input text-xs"
            >
              <option value="">All tools</option>
              {TOOLS.map((item) => (
                <option key={item} value={item}>
                  {item}
                </option>
              ))}
            </select>
          </label>
          <label className="block space-y-1.5 md:col-span-2">
            <span className="field-label">Rule</span>
            <select
              value={rule}
              onChange={(e) => {
                setRule(e.target.value);
                setOffset(0);
              }}
              className="field-input text-xs"
            >
              <option value="">All rules</option>
              {RULES.map((item) => (
                <option key={item} value={item}>
                  {ruleLabel(item)}
                </option>
              ))}
            </select>
          </label>
          <div className="flex items-end md:col-span-1">
            <button
              type="button"
              onClick={resetFilters}
              disabled={!hasFilters}
              className="btn-ghost w-full px-3 py-2.5 text-xs"
            >
              Clear
            </button>
          </div>
        </div>

        <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-line pt-3 text-[11px] text-ink-muted">
          <span>
            Showing <span className="font-semibold text-ink">{entries.length}</span> of{' '}
            <span className="font-semibold text-ink">{total}</span> decision{total === 1 ? '' : 's'}
            {hasFilters ? ' · filtered' : ''}
          </span>
          {stats && (
            <span>
              {stats.sessions} session{stats.sessions === 1 ? '' : 's'} recorded · max latency{' '}
              {formatMs(stats.max_latency_ms)}
            </span>
          )}
        </div>
      </div>

      {error && (
        <div className="flex items-start gap-2.5 rounded-xl border border-deny/20 bg-deny-soft p-3.5 text-sm text-deny">
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {chainStatus && (
        <div
          role="status"
          className={`rounded-xl border p-3 text-xs font-medium ${
            chainValid === false
              ? 'border-deny/25 bg-deny-soft text-deny'
              : 'border-allow/25 bg-allow-soft text-allow'
          }`}
        >
          {chainStatus}
        </div>
      )}

      {/* Table */}
      <div className="glass-panel overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left text-sm">
            <thead className="border-b border-line bg-canvas-alt/70 text-[10px] uppercase tracking-[0.14em] text-ink-muted">
              <tr>
                <th className="px-4 py-3 font-semibold">Decision</th>
                <th className="px-4 py-3 font-semibold">Tool</th>
                <th className="px-4 py-3 font-semibold">Rule</th>
                <th className="px-4 py-3 font-semibold">Taint</th>
                <th className="px-4 py-3 font-semibold">Arguments</th>
                <th className="px-4 py-3 text-right font-semibold">Latency</th>
                <th className="px-4 py-3 font-semibold">When</th>
                <th className="px-4 py-3" />
              </tr>
            </thead>
            <tbody className="divide-y divide-line/70">
              {loading && entries.length === 0 ? (
                <tr>
                  <td colSpan={8} className="px-4 py-12 text-center text-sm text-ink-muted">
                    <Loader2 className="mx-auto mb-2 h-5 w-5 animate-spin text-pine-600" />
                    Loading audit entries…
                  </td>
                </tr>
              ) : entries.length === 0 ? (
                <tr>
                  <td colSpan={8} className="px-4 py-12 text-center">
                    <Terminal className="mx-auto h-6 w-6 text-ink-faint" />
                    <p className="mt-2 text-sm font-medium text-ink">No decisions match these filters</p>
                    <p className="mt-1 text-xs text-ink-muted">
                      Clear the filters, or run an agent in the Judge Sandbox to generate real gate decisions.
                    </p>
                    {onOpenSandbox && (
                      <button type="button" onClick={onOpenSandbox} className="btn-ghost mt-3 px-3.5 py-2 text-xs">
                        Open Judge Sandbox
                      </button>
                    )}
                  </td>
                </tr>
              ) : (
                entries.map((entry: ToolCallAudit) => {
                  const isOpen = expanded === entry.audit_id;
                  const args = entry.arguments ?? {};
                  const summary = Object.entries(args)
                    .slice(0, 2)
                    .map(([key, value]) => `${key}: ${String(value).slice(0, 28)}`)
                    .join(' · ');
                  return (
                    <FragmentRow
                      key={entry.audit_id}
                      entry={entry}
                      isOpen={isOpen}
                      summary={summary}
                      onToggle={() => setExpanded(isOpen ? null : entry.audit_id)}
                    />
                  );
                })
              )}
            </tbody>
          </table>
        </div>

        {total > PAGE_SIZE && (
          <div className="flex items-center justify-between gap-3 border-t border-line bg-canvas-alt/50 px-4 py-3 text-xs text-ink-muted">
            <span>
              Page {Math.floor(offset / PAGE_SIZE) + 1} of {Math.max(1, Math.ceil(total / PAGE_SIZE))}
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => setOffset((prev) => Math.max(0, prev - PAGE_SIZE))}
                disabled={offset === 0 || loading}
                className="btn-ghost px-2.5 py-1.5 text-xs"
              >
                <ChevronLeft className="h-3.5 w-3.5" />
                Previous
              </button>
              <button
                type="button"
                onClick={() => setOffset((prev) => prev + PAGE_SIZE)}
                disabled={offset + PAGE_SIZE >= total || loading}
                className="btn-ghost px-2.5 py-1.5 text-xs"
              >
                Next
                <ChevronRight className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>
        )}
      </div>
    </section>
  );
}

function FragmentRow({
  entry,
  isOpen,
  summary,
  onToggle,
}: {
  entry: ToolCallAudit;
  isOpen: boolean;
  summary: string;
  onToggle: () => void;
}) {
  return (
    <>
      <tr
        onClick={onToggle}
        className="cursor-pointer align-top transition-colors hover:bg-pine-50/40"
      >
        <td className="px-4 py-3">
          <StatusBadge decision={entry.decision} />
        </td>
        <td className="px-4 py-3 font-mono text-xs font-medium text-ink">{entry.tool_name}</td>
        <td className="px-4 py-3">
          <span className="rounded-md border border-line bg-canvas-alt px-2 py-0.5 font-mono text-[10px] text-ink-soft">
            {ruleLabel(entry.rule_triggered)}
          </span>
        </td>
        <td className="px-4 py-3">
          <PassportChip tainted={entry.taint_active} originEmailId={entry.origin_email_id} />
        </td>
        <td className="max-w-[240px] truncate px-4 py-3 font-mono text-[11px] text-ink-muted">{summary || '—'}</td>
        <td className="px-4 py-3 text-right font-mono text-[11px] text-ink-muted">
          {entry.latency_ms !== undefined ? `${entry.latency_ms.toFixed(2)} ms` : '—'}
        </td>
        <td className="whitespace-nowrap px-4 py-3 text-[11px] text-ink-muted">{formatDateTime(entry.created_at)}</td>
        <td className="px-4 py-3 text-right">
          <ChevronDown
            className={`inline h-4 w-4 text-ink-faint transition-transform ${isOpen ? 'rotate-180' : ''}`}
          />
        </td>
      </tr>
      {isOpen && (
        <tr className="bg-canvas-alt/40">
          <td colSpan={8} className="px-4 pb-4 pt-1">
            <div className="grid grid-cols-1 gap-3 lg:grid-cols-3">
              <div className="lg:col-span-2">
                <p className="text-[10px] font-semibold uppercase tracking-[0.14em] text-ink-faint">
                  Full arguments
                </p>
                <pre className="code-block mt-1.5 max-h-64 overflow-auto whitespace-pre-wrap break-all">
                  {JSON.stringify(entry.arguments, null, 2)}
                </pre>
              </div>
              <dl className="space-y-2 rounded-xl border border-line bg-surface p-3.5 text-[11px]">
                <div>
                  <dt className="text-ink-faint">Audit ID</dt>
                  <dd className="break-all font-mono text-ink-soft">{entry.audit_id}</dd>
                </div>
                <div>
                  <dt className="text-ink-faint">Session</dt>
                  <dd className="break-all font-mono text-ink-soft">{entry.session_id}</dd>
                </div>
                <div>
                  <dt className="text-ink-faint">Idempotency key</dt>
                  <dd className="break-all font-mono text-ink-soft">{entry.idempotency_key}</dd>
                </div>
                <div>
                  <dt className="text-ink-faint">Recorded at</dt>
                  <dd className="text-ink-soft">{entry.created_at}</dd>
                </div>
                {entry.reason_code && (
                  <div>
                    <dt className="text-ink-faint">Policy decision</dt>
                    <dd className="font-mono text-ink-soft">
                      {entry.policy_id ?? 'lg-policy'} · {entry.reason_code}
                      {entry.risk_level ? ` (${entry.risk_level})` : ''}
                    </dd>
                  </div>
                )}
              </dl>
            </div>
          </td>
        </tr>
      )}
    </>
  );
}
