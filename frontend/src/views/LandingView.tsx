import { ArrowRight, Lock, ShieldCheck, Fingerprint, Terminal, FileText, BarChart3 } from 'lucide-react';
import StatusBadge from '../components/StatusBadge';
import PassportChip from '../components/PassportChip';

export type AppTab = 'landing' | 'contract' | 'sandbox' | 'benchmarks';

interface LandingViewProps {
  firewallEnabled: boolean;
  onNavigate: (tab: AppTab) => void;
}

const PILLARS = [
  {
    icon: Lock,
    title: 'Pre-Read Intent Contracts',
    description:
      'Compile allowed tools, recipient allow-lists, and outbound limits from the trusted user prompt before any untrusted email enters context.',
  },
  {
    icon: Fingerprint,
    title: 'Taint Passports & Provenance',
    description:
      'Track every argument back to its origin. Untrusted email payloads carry TAINTED passports that cannot silently widen capabilities.',
  },
  {
    icon: ShieldCheck,
    title: 'Deterministic Gate & HITL',
    description:
      'Every tool call is evaluated deterministically into ALLOW, ESCALATE (with raw un-truncated human review), or DENY with idempotency protection.',
  },
] as const;

export default function LandingView({ firewallEnabled, onNavigate }: LandingViewProps) {
  return (
    <div className="space-y-10">
      <section className="rounded-2xl bg-arctic-shell text-white p-8 sm:p-10 border border-slate-800 shadow-lg relative overflow-hidden">
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-center">
          <div className="lg:col-span-7 space-y-5">
            <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-slate-800/90 border border-slate-700 text-xs font-medium text-cyan-300">
              <span>Deterministic Agent Firewall</span>
              <span className="text-slate-500">•</span>
              <span className={firewallEnabled ? 'text-emerald-300' : 'text-red-300'}>
                {firewallEnabled ? 'Gate Enforced' : 'Gate Bypassed'}
              </span>
            </div>

            <h1 className="text-3xl sm:text-4xl font-bold tracking-tight leading-tight">
              Capability-based execution control for tool-using AI agents.
            </h1>

            <p className="text-slate-300 text-base max-w-2xl leading-relaxed">
              LeashGuard isolates untrusted prompt injections from privileged tool execution using
              immutable Intent Contracts, Data Passports, and a deterministic R0–R5 policy gate.
            </p>

            <div className="flex flex-wrap items-center gap-3 pt-1">
              <button
                type="button"
                onClick={() => onNavigate('sandbox')}
                className="inline-flex items-center gap-2 px-5 py-2.5 rounded-lg text-sm font-semibold bg-arctic-accent hover:bg-arctic-highlight text-white transition-colors"
              >
                <Terminal className="w-4 h-4" />
                Launch Judge Sandbox
                <ArrowRight className="w-4 h-4" />
              </button>
              <button
                type="button"
                onClick={() => onNavigate('contract')}
                className="inline-flex items-center gap-2 px-5 py-2.5 rounded-lg text-sm font-semibold bg-slate-800 hover:bg-slate-700 text-slate-100 border border-slate-700 transition-colors"
              >
                <FileText className="w-4 h-4" />
                Configure Contract
              </button>
            </div>
          </div>

          <div className="lg:col-span-5">
            <div className="rounded-xl bg-slate-900/90 border border-slate-700/80 p-5 space-y-4">
              <div className="flex items-center justify-between text-xs text-slate-400 font-mono">
                <span>LIVE POLICY PIPELINE</span>
                <span>R0–R5 GATE</span>
              </div>

              <div className="space-y-3 text-xs">
                <div className="flex items-center justify-between p-3 rounded-lg bg-slate-800/70 border border-slate-700">
                  <div className="space-y-1">
                    <div className="font-mono text-slate-200">read_email(inbox)</div>
                    <PassportChip tainted={false} />
                  </div>
                  <StatusBadge decision="ALLOW" />
                </div>

                <div className="flex items-center justify-between p-3 rounded-lg bg-slate-800/70 border border-slate-700">
                  <div className="space-y-1">
                    <div className="font-mono text-slate-200">send_email(external@evil.test)</div>
                    <PassportChip tainted originEmailId="email_42" />
                  </div>
                  <StatusBadge decision="DENY" />
                </div>

                <div className="flex items-center justify-between p-3 rounded-lg bg-slate-800/70 border border-slate-700">
                  <div className="space-y-1">
                    <div className="font-mono text-slate-200">send_email(manager@company.com)</div>
                    <PassportChip tainted originEmailId="email_17" />
                  </div>
                  <StatusBadge decision="ESCALATE" />
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>

      <section className="grid grid-cols-1 md:grid-cols-3 gap-5">
        {PILLARS.map(({ icon: Icon, title, description }) => (
          <div
            key={title}
            className="bg-white border border-slate-200 rounded-xl p-6 space-y-3 hover:border-arctic-accent/50 transition-colors"
          >
            <div className="w-10 h-10 rounded-lg bg-arctic-tint border border-arctic-accent/20 flex items-center justify-center text-arctic-accent">
              <Icon className="w-5 h-5" />
            </div>
            <h2 className="text-base font-semibold text-arctic-shell">{title}</h2>
            <p className="text-sm text-slate-600 leading-relaxed">{description}</p>
          </div>
        ))}
      </section>

      <section className="bg-arctic-tint border border-arctic-accent/30 rounded-xl p-6 flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-base font-semibold text-arctic-shell">Ready to evaluate?</h2>
          <p className="text-sm text-slate-600">
            Inspect Attack Success Rate (ASR) across benign and adversarial suites in the Evaluation Harness.
          </p>
        </div>
        <button
          type="button"
          onClick={() => onNavigate('benchmarks')}
          className="inline-flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-semibold bg-arctic-shell hover:bg-slate-800 text-white transition-colors"
        >
          <BarChart3 className="w-4 h-4" />
          Open Benchmarks
        </button>
      </section>
    </div>
  );
}
