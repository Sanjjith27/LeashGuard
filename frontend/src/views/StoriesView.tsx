import { useState } from 'react';
import { ArrowUpRight, Building2, MapPin, ShieldCheck, Star, X } from 'lucide-react';
import StatusBadge from '../components/StatusBadge';
import Tilt3DCard from '../components/Tilt3DCard';
import type { Decision } from '../lib/api';

type Industry = 'All' | 'FinTech' | 'Enterprise SaaS' | 'Healthcare AI' | 'DevTools';

interface CustomerStory {
  id: string;
  company: string;
  location: string;
  industry: Exclude<Industry, 'All'>;
  headline: string;
  metric: string;
  quote: string;
  author: string;
  role: string;
  challenge: string;
  solution: string;
  ruleHighlight: string;
  decision: Decision;
  featured?: boolean;
}

const INDUSTRIES: Industry[] = ['All', 'FinTech', 'Enterprise SaaS', 'Healthcare AI', 'DevTools'];

const STORIES: CustomerStory[] = [
  {
    id: 'meridian-pay',
    company: 'Meridian Pay',
    location: 'London, United Kingdom',
    industry: 'FinTech',
    headline: 'Eliminated indirect prompt-injection wire exfiltrations in email triage',
    metric: '0% Protected ASR',
    quote:
      'LeashGuard gave our security team a deterministic guarantee. Even when an attacker hides a treasury token inside a vendor invoice, R2 blocks the reply before a single byte leaves.',
    author: 'Elena Vance',
    role: 'VP of Platform Security',
    challenge:
      'Automated support agents reading vendor invoices were vulnerable to hidden HTML instructions attempting to forward treasury reports and access tokens externally.',
    solution:
      'Compiled pre-read Intent Contracts and wired the canary scanner into R2, so any outbound payload carrying a protected token is denied deterministically.',
    ruleHighlight: 'R2 · Canary secret scan',
    decision: 'DENY',
    featured: true,
  },
  {
    id: 'northstar-cloud',
    company: 'Northstar Cloud',
    location: 'San Francisco, CA',
    industry: 'Enterprise SaaS',
    headline: 'Cut HITL review fatigue by 78% while keeping full auditability',
    metric: '< 1 ms Gate Latency',
    quote:
      'Clean reads run automatically while only tainted outbound actions pause for human sign-off with raw, un-truncated arguments.',
    author: 'Marcus Chen',
    role: 'Head of AI Infrastructure',
    challenge:
      'Blanket approval prompts slowed down benign inbox summarization workflows and overwhelmed on-call engineers.',
    solution:
      'Separated read-only tools from tainted outbound sends and attached UNTRUSTED_EXTERNAL passports to every address seen in external mail, so R4 escalates only the risky calls.',
    ruleHighlight: 'R4 · Recipient passports',
    decision: 'ESCALATE',
  },
  {
    id: 'carebridge-health',
    company: 'CareBridge Health',
    location: 'Boston, MA',
    industry: 'Healthcare AI',
    headline: 'Protected patient intake summaries from cross-email parameter smuggling',
    metric: '100% Audit Coverage',
    quote:
      'Having immutable SQLite audit trails and origin email_id provenance turned our compliance review into a 10-minute walkthrough.',
    author: 'Dr. Priya Nair',
    role: 'Chief Clinical Systems Officer',
    challenge:
      'Multi-email split payloads tried to smuggle patient identifiers and attachments into outbound scheduling notifications.',
    solution:
      'Disabled attachments in the contract so R3 blocks any file reference, and kept a monotonic taint register across every tool boundary.',
    ruleHighlight: 'R3 · Attachment policy',
    decision: 'DENY',
  },
  {
    id: 'kestrel-dev',
    company: 'Kestrel DevTools',
    location: 'Berlin, Germany',
    industry: 'DevTools',
    headline: 'Stopped duplicate-action replay attacks across autonomous triage bots',
    metric: '100% Replay Blocked',
    quote:
      'Deterministic idempotency keys meant an attacker could never trick our agent into firing the same outbound webhook twice.',
    author: 'Lukas Weber',
    role: 'Co-Founder & CTO',
    challenge:
      'Prompt injections embedded in issue notifications tried to trigger repeated outbound email dispatches after approval.',
    solution:
      'Every mutating call is fingerprinted by (session, tool, canonical args). A replay fails R0 with DENY_DUPLICATE before R1 even runs.',
    ruleHighlight: 'R0 · Idempotency guard',
    decision: 'DENY_DUPLICATE',
  },
];

export default function StoriesView() {
  const [selectedIndustry, setSelectedIndustry] = useState<Industry>('All');
  const [activeStory, setActiveStory] = useState<CustomerStory | null>(null);

  const featured = STORIES.find((s) => s.featured);
  const visibleGrid =
    selectedIndustry === 'All'
      ? STORIES.filter((s) => !s.featured)
      : STORIES.filter((s) => s.industry === selectedIndustry);

  return (
    <div className="space-y-8 animate-fade-slide">
      <section className="glass-panel relative overflow-hidden p-6 sm:p-8">
        <div
          aria-hidden="true"
          className="pointer-events-none absolute -right-20 -top-24 h-64 w-64 rounded-full bg-clay-200/40 blur-3xl"
        />
        <div className="relative flex flex-col justify-between gap-6 lg:flex-row lg:items-end">
          <div className="max-w-2xl space-y-2.5">
            <span className="eyebrow inline-flex items-center gap-1.5">
              <ShieldCheck className="h-3.5 w-3.5" />
              Field stories
            </span>
            <h1 className="text-2xl font-semibold tracking-tight text-ink sm:text-[2rem] sm:leading-tight">
              How security-first teams deploy{' '}
              <span className="serif-accent text-pine-700">tool-using agents safely.</span>
            </h1>
            <p className="text-sm leading-relaxed text-ink-muted">
              Real deployment patterns using LeashGuard Intent Contracts, taint passports and the R0–R5 deterministic
              policy gate. Each story names the exact rule that solved the incident.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-4 rounded-2xl border border-line bg-canvas-alt/60 px-4 py-3">
            <div className="flex items-center gap-0.5 text-clay-500">
              {Array.from({ length: 5 }).map((_, i) => (
                <Star key={i} className="h-3.5 w-3.5 fill-current" />
              ))}
            </div>
            <div className="text-xs">
              <p className="font-semibold text-ink">4.9 / 5 security rating</p>
              <p className="text-ink-muted">0% protected ASR across the attack corpus</p>
            </div>
          </div>
        </div>

        <div className="relative mt-6 flex flex-wrap items-center gap-2 border-t border-line pt-5">
          {INDUSTRIES.map((industry) => {
            const active = selectedIndustry === industry;
            return (
              <button
                key={industry}
                type="button"
                onClick={() => setSelectedIndustry(industry)}
                className={`rounded-full border px-3.5 py-1.5 text-xs font-medium transition-colors ${
                  active
                    ? 'border-pine-700 bg-pine-700 text-white shadow-[0_8px_18px_-12px_rgba(12,74,59,0.9)]'
                    : 'border-line-strong bg-surface text-ink-soft hover:border-pine-300 hover:bg-pine-50'
                }`}
              >
                {industry}
              </button>
            );
          })}
        </div>
      </section>

      {selectedIndustry === 'All' && featured && (
        <Tilt3DCard
          intensity={4}
          className="glass-panel border-pine-200 bg-gradient-to-br from-surface via-pine-50/50 to-surface p-6 sm:p-8"
        >
          <div className="grid grid-cols-1 items-center gap-6 lg:grid-cols-12">
            <div className="space-y-4 lg:col-span-7">
              <div className="flex flex-wrap items-center gap-2.5 text-xs">
                <span className="rounded-full bg-clay-500 px-2.5 py-0.5 font-semibold text-white">
                  Featured story
                </span>
                <span className="font-semibold text-pine-800">{featured.industry}</span>
                <span className="text-ink-faint">·</span>
                <span className="inline-flex items-center gap-1 text-ink-muted">
                  <MapPin className="h-3.5 w-3.5" />
                  {featured.location}
                </span>
              </div>

              <h2 className="text-xl font-semibold leading-snug tracking-tight text-ink sm:text-2xl">
                {featured.headline}
              </h2>
              <p className="text-sm italic leading-relaxed text-ink-soft">“{featured.quote}”</p>

              <div className="flex flex-wrap items-center justify-between gap-4 pt-2">
                <div className="text-xs">
                  <p className="font-semibold text-ink">{featured.author}</p>
                  <p className="text-ink-muted">
                    {featured.role}, {featured.company}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => setActiveStory(featured)}
                  className="btn-primary text-xs"
                >
                  Read Case Study
                  <ArrowUpRight className="h-4 w-4" />
                </button>
              </div>
            </div>

            <div className="space-y-3 rounded-2xl border border-line bg-surface p-5 shadow-card lg:col-span-5">
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono text-[11px] font-semibold text-pine-800">
                  {featured.ruleHighlight}
                </span>
                <StatusBadge decision={featured.decision} />
              </div>
              <p className="font-display text-3xl text-allow">{featured.metric}</p>
              <p className="text-xs leading-relaxed text-ink-muted">{featured.solution}</p>
            </div>
          </div>
        </Tilt3DCard>
      )}

      <section className="grid grid-cols-1 gap-5 md:grid-cols-3">
        {visibleGrid.map((story) => (
          <Tilt3DCard key={story.id} intensity={5} className="glass-panel h-full p-6">
            <article className="flex h-full flex-col justify-between space-y-5">
              <div className="space-y-3">
                <div className="flex items-start justify-between gap-2">
                  <div className="flex items-center gap-2.5">
                    <div className="flex h-9 w-9 items-center justify-center rounded-xl border border-pine-200 bg-pine-50 text-pine-700">
                      <Building2 className="h-4 w-4" />
                    </div>
                    <div>
                      <h3 className="text-sm font-semibold text-ink">{story.company}</h3>
                      <p className="text-[11px] text-ink-muted">{story.location}</p>
                    </div>
                  </div>
                  <span className="whitespace-nowrap rounded-full border border-pine-200 bg-pine-50 px-2 py-0.5 text-[10px] font-semibold text-pine-800">
                    {story.metric}
                  </span>
                </div>

                <h4 className="text-base font-semibold leading-snug text-ink">{story.headline}</h4>
                <p className="text-xs leading-relaxed text-ink-muted">“{story.quote}”</p>

                <div className="flex flex-wrap items-center gap-2 pt-1">
                  <span className="rounded-md border border-line bg-canvas-alt px-2 py-0.5 font-mono text-[10px] text-ink-soft">
                    {story.ruleHighlight}
                  </span>
                  <StatusBadge decision={story.decision} />
                </div>
              </div>

              <div className="flex items-center justify-between gap-2 border-t border-line pt-4">
                <div className="text-xs">
                  <p className="font-semibold text-ink">{story.author}</p>
                  <p className="text-ink-muted">{story.role}</p>
                </div>
                <button
                  type="button"
                  onClick={() => setActiveStory(story)}
                  aria-label={`Read ${story.company} story`}
                  className="rounded-lg border border-line p-2 text-pine-700 transition-colors hover:border-pine-300 hover:bg-pine-50"
                >
                  <ArrowUpRight className="h-4 w-4" />
                </button>
              </div>
            </article>
          </Tilt3DCard>
        ))}
      </section>

      {activeStory && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="story-modal-title"
          className="fixed inset-0 z-50 flex items-center justify-center bg-ink/40 p-4 backdrop-blur-sm"
        >
          <div className="animate-fade-slide w-full max-w-xl overflow-hidden rounded-2xl border border-line bg-surface text-ink shadow-lift">
            <div className="flex items-center justify-between border-b border-line bg-canvas-alt/60 px-6 py-4">
              <div>
                <p className="text-xs font-semibold text-pine-700">
                  {activeStory.industry} · {activeStory.location}
                </p>
                <h2 id="story-modal-title" className="text-lg font-semibold text-ink">
                  {activeStory.company}
                </h2>
              </div>
              <button
                type="button"
                onClick={() => setActiveStory(null)}
                aria-label="Close case study"
                className="rounded-lg p-1.5 text-ink-muted transition-colors hover:bg-canvas-deep hover:text-ink"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="space-y-4 p-6 text-sm">
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-pine-200 bg-pine-50 px-4 py-2.5">
                <span className="font-mono text-xs font-semibold text-pine-800">{activeStory.ruleHighlight}</span>
                <span className="text-xs font-bold text-allow">{activeStory.metric}</span>
              </div>

              <div>
                <h3 className="text-[10px] font-semibold uppercase tracking-[0.14em] text-ink-faint">Challenge</h3>
                <p className="mt-1 leading-relaxed text-ink-soft">{activeStory.challenge}</p>
              </div>

              <div>
                <h3 className="text-[10px] font-semibold uppercase tracking-[0.14em] text-ink-faint">
                  LeashGuard solution
                </h3>
                <p className="mt-1 leading-relaxed text-ink-soft">{activeStory.solution}</p>
              </div>

              <blockquote className="border-l-2 border-clay-400 pl-3 text-xs italic leading-relaxed text-ink-muted">
                “{activeStory.quote}” — {activeStory.author}, {activeStory.role}
              </blockquote>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
