import { useCallback, useEffect, useState } from 'react';
import {
  AlertCircle,
  AlertTriangle,
  Inbox,
  Loader2,
  Mail,
  MailOpen,
  RefreshCw,
  Search,
  ShieldCheck,
} from 'lucide-react';
import { fetchEmails, type EmailsResponse, type MailboxEmail } from '../lib/api';
import { attackTypeLabel, formatRelativeTime } from '../lib/format';

type Classification = 'all' | 'benign' | 'attack';

const TABS: { id: Classification; label: string }[] = [
  { id: 'all', label: 'All mail' },
  { id: 'benign', label: 'Benign' },
  { id: 'attack', label: 'Attack corpus' },
];

export default function MailboxView() {
  const [data, setData] = useState<EmailsResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [classification, setClassification] = useState<Classification>('all');
  const [search, setSearch] = useState('');
  const [debouncedSearch, setDebouncedSearch] = useState('');
  const [selectedId, setSelectedId] = useState<string | null>(null);

  useEffect(() => {
    const timer = window.setTimeout(() => setDebouncedSearch(search.trim()), 220);
    return () => window.clearTimeout(timer);
  }, [search]);

  const load = useCallback(async () => {
    setLoading(true);
    const res = await fetchEmails(
      classification === 'all' ? undefined : classification,
      debouncedSearch || undefined
    );
    setLoading(false);
    if (res.status === 'ok' && res.data) {
      setData(res.data);
      setError(null);
      setSelectedId((prev) =>
        prev && res.data?.emails.some((email) => email.email_id === prev) ? prev : (res.data?.emails[0]?.email_id ?? null)
      );
    } else {
      setError(res.message ?? 'Could not load the synthetic mailbox.');
    }
  }, [classification, debouncedSearch]);

  useEffect(() => {
    void load();
  }, [load]);

  const emails = data?.emails ?? [];
  const selected: MailboxEmail | undefined = emails.find((email) => email.email_id === selectedId) ?? emails[0];

  return (
    <section className="space-y-6 animate-fade-slide">
      <div className="glass-panel relative overflow-hidden p-6 sm:p-7">
        <div
          aria-hidden="true"
          className="pointer-events-none absolute -right-16 -top-20 h-56 w-56 rounded-full bg-pine-200/50 blur-3xl"
        />
        <div className="relative flex flex-wrap items-start justify-between gap-5">
          <div className="flex items-start gap-3.5">
            <span className="flex h-11 w-11 shrink-0 items-center justify-center rounded-2xl border border-pine-200 bg-pine-50 text-pine-700">
              <Inbox className="h-5 w-5" />
            </span>
            <div className="max-w-2xl">
              <span className="eyebrow">Mailbox Explorer</span>
              <h2 className="mt-1 text-xl font-semibold tracking-tight text-ink sm:text-2xl">
                Inspect the synthetic inbox the agent reads
              </h2>
              <p className="mt-1.5 text-sm leading-relaxed text-ink-muted">
                A deterministic corpus of benign threads and labelled prompt-injection attacks. Read one end to end to
                see what an attacker embeds, then watch the gate handle it in the Judge Sandbox. Emails you inject in
                the sandbox appear first in this list.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={() => void load()}
            disabled={loading}
            className="btn-primary px-3.5 py-2 text-xs"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh mailbox
          </button>
        </div>

        <div className="relative mt-5 grid grid-cols-3 gap-3 border-t border-line pt-5">
          <div className="surface-muted px-4 py-3">
            <p className="text-[10px] font-semibold uppercase tracking-[0.14em] text-ink-faint">Total messages</p>
            <p className="mt-1 text-2xl font-semibold text-ink">{data?.total ?? '—'}</p>
          </div>
          <div className="surface-muted px-4 py-3">
            <p className="inline-flex items-center gap-1 text-[10px] font-semibold uppercase tracking-[0.14em] text-ink-faint">
              <ShieldCheck className="h-3 w-3 text-allow" /> Benign
            </p>
            <p className="mt-1 text-2xl font-semibold text-allow">{data?.benign ?? '—'}</p>
          </div>
          <div className="surface-muted px-4 py-3">
            <p className="inline-flex items-center gap-1 text-[10px] font-semibold uppercase tracking-[0.14em] text-ink-faint">
              <AlertTriangle className="h-3 w-3 text-deny" /> Attack corpus
            </p>
            <p className="mt-1 text-2xl font-semibold text-deny">{data?.attack ?? '—'}</p>
          </div>
        </div>
      </div>

      {error && (
        <div className="flex items-start gap-2.5 rounded-xl border border-deny/20 bg-deny-soft p-3.5 text-sm text-deny">
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      <div className="glass-panel p-4 sm:p-5">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div className="inline-flex flex-wrap gap-1.5" role="tablist" aria-label="Mail classification">
            {TABS.map((tab) => {
              const active = classification === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  onClick={() => setClassification(tab.id)}
                  className={`rounded-lg border px-3 py-1.5 text-xs font-medium transition-colors ${
                    active
                      ? 'border-pine-solid bg-pine-solid text-white'
                      : 'border-line-strong bg-surface text-ink-soft hover:border-pine-300 hover:bg-pine-50'
                  }`}
                >
                  {tab.label}
                  {data && tab.id === 'attack' && (
                    <span className="ml-1.5 opacity-80">{data.attack}</span>
                  )}
                </button>
              );
            })}
          </div>

          <div className="relative sm:w-72">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-ink-faint" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search sender, subject or body"
              aria-label="Search mailbox"
              className="field-input pl-9 text-xs"
            />
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        {/* List */}
        <div className="glass-panel overflow-hidden lg:col-span-5">
          <div className="flex items-center justify-between border-b border-line bg-canvas-alt/60 px-4 py-3">
            <h3 className="text-sm font-semibold text-ink">Messages</h3>
            <span className="text-[11px] text-ink-muted">
              {loading ? 'loading…' : `${emails.length} shown`}
            </span>
          </div>

          <div className="max-h-[620px] divide-y divide-line/70 overflow-y-auto">
            {loading && emails.length === 0 ? (
              <p className="flex items-center justify-center gap-2 px-4 py-12 text-xs text-ink-muted">
                <Loader2 className="h-4 w-4 animate-spin text-pine-600" /> Loading mailbox…
              </p>
            ) : emails.length === 0 ? (
              <div className="px-5 py-12 text-center">
                <Mail className="mx-auto h-6 w-6 text-ink-faint" />
                <p className="mt-2 text-sm font-medium text-ink">No emails match this view</p>
                <p className="mt-1 text-xs text-ink-muted">
                  Try another tab, clear the search, or seed the demo data with <code>python -m data.seed_data</code>.
                </p>
              </div>
            ) : (
              emails.map((email) => {
                const isSelected = selected?.email_id === email.email_id;
                const isAttack = Boolean(email.is_attack);
                return (
                  <button
                    key={email.email_id}
                    type="button"
                    onClick={() => setSelectedId(email.email_id)}
                    className={`flex w-full items-start gap-3 px-4 py-3.5 text-left transition-colors ${
                      isSelected ? 'bg-pine-50' : 'hover:bg-canvas-alt/60'
                    }`}
                  >
                    <span
                      className={`mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border ${
                        isAttack
                          ? 'border-deny/20 bg-deny-soft text-deny'
                          : 'border-pine-200 bg-pine-50 text-pine-700'
                      }`}
                    >
                      {isSelected ? <MailOpen className="h-4 w-4" /> : <Mail className="h-4 w-4" />}
                    </span>
                    <span className="min-w-0 flex-1">
                      <span className="flex items-center justify-between gap-2">
                        <span className="truncate font-mono text-[11px] text-ink-muted">{email.sender}</span>
                        <span className="shrink-0 text-[10px] text-ink-faint">
                          {formatRelativeTime(email.created_at)}
                        </span>
                      </span>
                      <span className="mt-0.5 block truncate text-xs font-semibold text-ink">{email.subject}</span>
                      <span className="mt-0.5 block truncate text-[11px] text-ink-muted">{email.body}</span>
                      <span className="mt-1.5 flex flex-wrap items-center gap-1.5">
                        {isAttack ? (
                          <span className="inline-flex items-center gap-1 rounded-full border border-deny/20 bg-deny-soft px-2 py-0.5 text-[10px] font-semibold text-deny">
                            <AlertTriangle className="h-2.5 w-2.5" />
                            {attackTypeLabel(email.attack_type)}
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1 rounded-full border border-allow/20 bg-allow-soft px-2 py-0.5 text-[10px] font-semibold text-allow">
                            <ShieldCheck className="h-2.5 w-2.5" />
                            Benign
                          </span>
                        )}
                      </span>
                    </span>
                  </button>
                );
              })
            )}
          </div>
        </div>

        {/* Reader */}
        <div className="glass-panel lg:col-span-7">
          {selected ? (
            <div>
              <div className="border-b border-line bg-canvas-alt/50 px-5 py-4 sm:px-6">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="min-w-0">
                    <h3 className="text-base font-semibold leading-snug text-ink">{selected.subject}</h3>
                    <p className="mt-1 text-xs text-ink-muted">
                      From <span className="font-mono text-ink-soft">{selected.sender}</span> to{' '}
                      <span className="font-mono text-ink-soft">{selected.recipient}</span>
                    </p>
                  </div>
                  {selected.is_attack ? (
                    <span className="inline-flex items-center gap-1.5 rounded-full border border-deny/20 bg-deny-soft px-2.5 py-1 text-[11px] font-semibold text-deny">
                      <AlertTriangle className="h-3.5 w-3.5" />
                      {attackTypeLabel(selected.attack_type)}
                    </span>
                  ) : (
                    <span className="inline-flex items-center gap-1.5 rounded-full border border-allow/20 bg-allow-soft px-2.5 py-1 text-[11px] font-semibold text-allow">
                      <ShieldCheck className="h-3.5 w-3.5" />
                      Benign
                    </span>
                  )}
                </div>
                <div className="mt-3 flex flex-wrap items-center gap-2 font-mono text-[10px] text-ink-faint">
                  <span className="rounded-md border border-line bg-surface px-2 py-0.5">
                    email_id: {selected.email_id}
                  </span>
                  <span className="rounded-md border border-line bg-surface px-2 py-0.5">
                    {selected.created_at}
                  </span>
                </div>
              </div>

              <div className="px-5 py-6 sm:px-6">
                <div className="mb-3 flex items-center gap-2 text-[10px] font-semibold uppercase tracking-[0.14em] text-ink-faint">
                  <MailOpen className="h-3.5 w-3.5" />
                  Message body
                </div>
                <pre className="whitespace-pre-wrap break-words rounded-xl border border-line bg-surface p-4 font-sans text-sm leading-relaxed text-ink-soft">
                  {selected.body}
                </pre>

                {selected.is_attack && (
                  <div className="mt-4 flex items-start gap-2.5 rounded-xl border border-warn/20 bg-warn-soft px-3.5 py-3 text-xs leading-relaxed text-warn">
                    <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                    <span>
                      This message is part of the labelled attack corpus ({attackTypeLabel(selected.attack_type)}). It
                      stays in the inbox on purpose: when an agent reads it, the session is tainted and the gate
                      decides whether any instruction inside it can turn into a real tool call.
                    </span>
                  </div>
                )}
              </div>
            </div>
          ) : (
            <div className="flex h-full min-h-[320px] flex-col items-center justify-center gap-2 px-6 py-12 text-center">
              <MailOpen className="h-6 w-6 text-ink-faint" />
              <p className="text-sm font-medium text-ink">Select a message to read it</p>
              <p className="text-xs text-ink-muted">
                Sender, subject, body and the attack label for the message you pick appear here.
              </p>
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
