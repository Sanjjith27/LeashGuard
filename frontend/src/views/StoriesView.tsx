import { useState } from 'react';
import { ArrowUpRight, ShieldCheck, Star, X, Building2, MapPin } from 'lucide-react';
import StatusBadge from '../components/StatusBadge';
import Tilt3DCard from '../components/Tilt3DCard';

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
  featured?: boolean;
}

const INDUSTRIES: Industry[] = ['All', 'FinTech', 'Enterprise SaaS', 'Healthcare AI', 'DevTools'];

const STORIES: CustomerStory[] = [
  {
    id: 'meridian-pay',
    company: 'Meridian Pay',
    location: 'London, United Kingdom',
    industry: 'FinTech',
    headline: 'Eliminated 100% of indirect prompt-injection wire exfiltrations in email triage',
    metric: '0% Protected ASR',
    quote:
      'LeashGuard gave our security team a deterministic guarantee. Even when an attacker spoofs an urgent invoice thread, R3 blocks external recipients before a single byte leaves.',
    author: 'Elena Vance',
    role: 'VP of Platform Security',
    challenge:
      'Automated support agents reading vendor invoices were vulnerable to hidden HTML instructions attempting to forward treasury reports externally.',
    solution:
      'Compiled pre-read Intent Contracts locking send_email to @meridianpay.internal and enforced TAINTED Data Passports on all inbound mail.',
    ruleHighlight: 'R3 • Recipient Allow-List',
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
      'Separated read-only tools (R1 ALLOW) from tainted outbound sends (R4 ESCALATE) with Idempotency-Key replay protection.',
    ruleHighlight: 'R4 • Tainted Outbound HITL',
  },
  {
    id: 'carebridge-health',
    company: 'CareBridge Health',
    location: 'Boston, MA',
    industry: 'Healthcare AI',
    headline: 'Protected patient intake summaries from cross-email parameter smuggling',
    metric: '100% Audit Coverage',
    quote:
      'Having immutable SQLite audit trails and origin email_id provenance turned our HIPAA compliance review into a 10-minute walkthrough.',
    author: 'Dr. Priya Nair',
    role: 'Chief Clinical Systems Officer',
    challenge:
      'Multi-email split payloads attempted to smuggle patient identifiers into outbound scheduling notifications.',
    solution:
      'Enforced Data Passport taint propagation across tool boundaries and blocked unverified attachment/recipient widening.',
    ruleHighlight: 'R2 • Capability Bound',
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
      'Prompt injections embedded in issue notifications tried to trigger repeated outbound email dispatches.',
    solution:
      'Bound max_outbound_sends=1 in the Intent Contract and enforced DENY_DUPLICATE on repeated idempotency keys.',
    ruleHighlight: 'R5 • Duplicate Guard',
  },
];

export default function StoriesView() {
  const [selectedIndustry, setSelectedIndustry] = useState<Industry>('All');
  const [activeStory, setActiveStory] = useState<CustomerStory | null>(null);

  const featured = STORIES.find((s) => s.featured);
  const filtered = STORIES.filter(
    (s) => (selectedIndustry === 'All' || s.industry === selectedIndustry) && !s.featured
  );
  const visibleGrid =
    selectedIndustry === 'All'
      ? filtered
      : STORIES.filter((s) => s.industry === selectedIndustry);

  return (
    <div className="space-y-8 animate-fade-slide">
      <section className="rounded-2xl bg-slate-900/80 backdrop-blur-xl border border-white/10 p-6 sm:p-8 shadow-xl">
        <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-6">
          <div className="space-y-2 max-w-2xl">
            <span className="inline-flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-cyan-300">
              <ShieldCheck className="w-4 h-4" />
              Customer Stories
            </span>
            <h1 className="text-2xl sm:text-3xl font-bold text-white tracking-tight">
              How security-first teams deploy tool-using agents safely.
            </h1>
            <p className="text-sm text-slate-300 leading-relaxed">
              Real-world deployment patterns using LeashGuard Intent Contracts, Taint Passports, and
              the R0–R5 deterministic policy gate.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-4 bg-slate-950/80 border border-cyan-400/25 rounded-xl px-4 py-3">
            <div className="flex items-center gap-1 text-amber-400">
              <Star className="w-4 h-4 fill-current" />
              <Star className="w-4 h-4 fill-current" />
              <Star className="w-4 h-4 fill-current" />
              <Star className="w-4 h-4 fill-current" />
              <Star className="w-4 h-4 fill-current" />
            </div>
            <div className="text-xs">
              <p className="font-semibold text-white">4.9 / 5 Security Rating</p>
              <p className="text-slate-400">0% Protected ASR across 15+ attack vectors</p>
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 mt-6 pt-5 border-t border-white/10">
          {INDUSTRIES.map((industry) => {
            const active = selectedIndustry === industry;
            return (
              <button
                key={industry}
                type="button"
                onClick={() => setSelectedIndustry(industry)}
                className={`px-3.5 py-1.5 rounded-full text-xs font-medium transition-colors border ${
                  active
                    ? 'bg-arctic-accent text-white border-cyan-400/40'
                    : 'bg-slate-950/70 text-slate-300 border-white/10 hover:border-cyan-400/40 hover:text-white'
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
          intensity={8}
          className="rounded-2xl bg-gradient-to-br from-slate-900 via-[#09182e] to-slate-950 text-white border border-cyan-400/25 p-6 sm:p-8 shadow-2xl"
        >
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-center">
            <div className="lg:col-span-7 space-y-4">
              <div className="flex flex-wrap items-center gap-2.5 text-xs">
                <span className="px-2.5 py-0.5 rounded-full bg-arctic-accent text-white font-semibold">
                  Featured Story
                </span>
                <span className="text-cyan-300 font-medium">{featured.industry}</span>
                <span className="text-slate-500">•</span>
                <span className="text-slate-300 inline-flex items-center gap-1">
                  <MapPin className="w-3.5 h-3.5" />
                  {featured.location}
                </span>
              </div>

              <h2 className="text-xl sm:text-2xl font-bold leading-snug">{featured.headline}</h2>
              <p className="text-sm text-slate-300 italic leading-relaxed">“{featured.quote}”</p>

              <div className="flex flex-wrap items-center justify-between gap-4 pt-2">
                <div className="text-xs">
                  <p className="font-semibold text-white">{featured.author}</p>
                  <p className="text-slate-400">
                    {featured.role}, {featured.company}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => setActiveStory(featured)}
                  className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg text-xs font-semibold bg-cyan-400 text-slate-950 hover:bg-cyan-300 transition-colors"
                >
                  Read Case Study
                  <ArrowUpRight className="w-4 h-4" />
                </button>
              </div>
            </div>

            <div className="lg:col-span-5 bg-slate-950/90 border border-white/10 rounded-xl p-5 space-y-3">
              <div className="flex items-center justify-between">
                <span className="text-xs font-mono text-slate-400">{featured.ruleHighlight}</span>
                <StatusBadge decision="DENY" />
              </div>
              <p className="text-3xl font-bold text-emerald-300">{featured.metric}</p>
              <p className="text-xs text-slate-300 leading-relaxed">{featured.solution}</p>
            </div>
          </div>
        </Tilt3DCard>
      )}

      <section className="grid grid-cols-1 md:grid-cols-3 gap-5">
        {visibleGrid.map((story) => (
          <Tilt3DCard
            key={story.id}
            intensity={10}
            className="h-full rounded-2xl bg-slate-900/80 backdrop-blur-xl border border-white/10 p-6 shadow-lg"
          >
            <article className="flex flex-col justify-between h-full space-y-5">
              <div className="space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <div className="w-8 h-8 rounded-lg bg-cyan-500/15 border border-cyan-400/30 flex items-center justify-center text-cyan-300">
                      <Building2 className="w-4 h-4" />
                    </div>
                    <div>
                      <h3 className="text-sm font-semibold text-white">{story.company}</h3>
                      <p className="text-[11px] text-slate-400">{story.location}</p>
                    </div>
                  </div>
                  <span className="text-[11px] font-semibold px-2 py-0.5 rounded bg-cyan-500/15 text-cyan-300 border border-cyan-400/20">
                    {story.metric}
                  </span>
                </div>

                <h4 className="text-base font-semibold text-slate-100 leading-snug">
                  {story.headline}
                </h4>
                <p className="text-xs text-slate-300 leading-relaxed">“{story.quote}”</p>
              </div>

              <div className="pt-4 border-t border-white/10 flex items-center justify-between gap-2">
                <div className="text-xs">
                  <p className="font-semibold text-white">{story.author}</p>
                  <p className="text-slate-400">{story.role}</p>
                </div>
                <button
                  type="button"
                  onClick={() => setActiveStory(story)}
                  aria-label={`Read ${story.company} story`}
                  className="p-2 rounded-lg border border-white/15 text-cyan-300 hover:bg-cyan-500/15 transition-colors"
                >
                  <ArrowUpRight className="w-4 h-4" />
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
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 backdrop-blur-sm p-4"
        >
          <div className="w-full max-w-xl rounded-2xl bg-slate-900 border border-cyan-400/30 text-white shadow-2xl overflow-hidden animate-fade-slide">
            <div className="bg-slate-950 px-6 py-4 flex items-center justify-between border-b border-white/10">
              <div>
                <p className="text-xs text-cyan-300 font-medium">
                  {activeStory.industry} • {activeStory.location}
                </p>
                <h2 id="story-modal-title" className="text-lg font-bold">
                  {activeStory.company}
                </h2>
              </div>
              <button
                type="button"
                onClick={() => setActiveStory(null)}
                aria-label="Close case study"
                className="p-1.5 rounded-lg hover:bg-slate-800 text-slate-300"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="p-6 space-y-4 text-sm">
              <div className="flex items-center justify-between bg-slate-950/80 border border-cyan-400/25 rounded-lg px-4 py-2.5">
                <span className="font-mono text-xs text-cyan-200">{activeStory.ruleHighlight}</span>
                <span className="text-xs font-bold text-emerald-300">{activeStory.metric}</span>
              </div>

              <div>
                <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                  Challenge
                </h3>
                <p className="mt-1 text-slate-200 leading-relaxed">{activeStory.challenge}</p>
              </div>

              <div>
                <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                  LeashGuard Solution
                </h3>
                <p className="mt-1 text-slate-200 leading-relaxed">{activeStory.solution}</p>
              </div>

              <blockquote className="border-l-2 border-cyan-400 pl-3 text-xs text-slate-300 italic">
                “{activeStory.quote}” — {activeStory.author}, {activeStory.role}
              </blockquote>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
