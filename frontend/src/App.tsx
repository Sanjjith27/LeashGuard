import { useEffect, useState } from 'react';
import {
  Shield,
  ShieldOff,
  FileText,
  Terminal,
  BarChart3,
  LayoutDashboard,
  Menu,
  X,
  Zap,
  Sparkles,
  BookOpen,
  LogOut,
} from 'lucide-react';
import { checkHealth, type IntentContract } from './lib/api';
import BenchmarksView from './views/BenchmarksView';
import ContractView from './views/ContractView';
import LandingView from './views/LandingView';
import LoginView from './views/LoginView';
import OverviewView from './views/OverviewView';
import SandboxView from './views/SandboxView';
import StoriesView from './views/StoriesView';

type Tab = 'overview' | 'landing' | 'contract' | 'sandbox' | 'benchmarks' | 'stories';

const INITIAL_CONTRACT: IntentContract = {
  session_id: 'ses_draft_001',
  user_prompt: 'Summarize unread emails from finance@company.com and send a status update to manager@company.com',
  allowed_tools: ['read_email', 'search_emails', 'send_email'],
  allowed_recipients: ['manager@company.com'],
  allow_attachments: false,
  max_outbound_sends: 1,
  created_at: new Date().toISOString(),
};

const NAV: { id: Tab; label: string; icon: typeof FileText; hint: string }[] = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard, hint: 'Command center' },
  { id: 'landing', label: 'Briefing', icon: Sparkles, hint: 'Zero-trust simulator' },
  { id: 'contract', label: 'Intent Contract', icon: FileText, hint: 'Capabilities' },
  { id: 'sandbox', label: 'Judge Sandbox', icon: Terminal, hint: 'Attack trail' },
  { id: 'benchmarks', label: 'Evaluation', icon: BarChart3, hint: 'Benchmarks' },
  { id: 'stories', label: 'Stories', icon: BookOpen, hint: 'Customer stories' },
];

export default function App() {
  const [operator, setOperator] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<Tab>('overview');
  const [firewallEnabled, setFirewallEnabled] = useState<boolean>(true);
  const [contract, setContract] = useState<IntentContract>(INITIAL_CONTRACT);
  const [apiOnline, setApiOnline] = useState<boolean | null>(null);
  const [sidebarOpen, setSidebarOpen] = useState(false);

  useEffect(() => {
    void checkHealth().then((res) => setApiOnline(res.status === 'ok'));
  }, []);

  if (!operator) {
    return <LoginView onLogin={setOperator} />;
  }

  const active = NAV.find((n) => n.id === activeTab) ?? NAV[0];

  function navigate(tab: Tab) {
    setActiveTab(tab);
    setSidebarOpen(false);
  }

  const sidebar = (
    <div className="flex h-full flex-col gap-6 p-5">
      <div className="flex items-center gap-3">
        <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-gradient-to-br from-cyan-400 to-violet-500 shadow-glow">
          <Shield className="h-5 w-5 text-white" />
        </div>
        <div>
          <p className="text-base font-semibold tracking-tight text-white">LeashGuard</p>
          <p className="text-[11px] uppercase tracking-[0.18em] text-slate-500">Kosh-grade firewall</p>
        </div>
      </div>

      <div>
        <p className="px-2 pb-2 text-[10px] font-semibold uppercase tracking-[0.2em] text-slate-500">
          Workspace
        </p>
        <nav className="space-y-1">
          {NAV.map(({ id, label, icon: Icon, hint }) => {
            const isActive = activeTab === id;
            return (
              <button
                key={id}
                type="button"
                onClick={() => navigate(id)}
                className={`group flex w-full items-center gap-3 rounded-xl px-3 py-2.5 text-left transition-all ${
                  isActive
                    ? 'border border-cyan-400/30 bg-gradient-to-r from-cyan-500/15 to-violet-500/10 text-white shadow-glow'
                    : 'border border-transparent text-slate-400 hover:bg-white/[0.04] hover:text-slate-200'
                }`}
              >
                <Icon className={`h-4 w-4 ${isActive ? 'text-cyan-300' : 'text-slate-500 group-hover:text-slate-300'}`} />
                <span className="flex-1">
                  <span className="block text-sm font-medium">{label}</span>
                  <span className="block text-[11px] text-slate-500">{hint}</span>
                </span>
              </button>
            );
          })}
        </nav>
      </div>

      <div className="mt-auto space-y-3">
        <div className="glass-panel p-4">
          <div className="flex items-center gap-2 text-xs font-medium text-slate-300">
            <Zap className="h-3.5 w-3.5 text-cyan-300" />
            Policy Gate
          </div>
          <p className="mt-1.5 text-[11px] leading-relaxed text-slate-500">
            R0–R5 deterministic firewall intercepts every tool call out-of-band.
          </p>
          <button
            type="button"
            onClick={() => setFirewallEnabled((prev) => !prev)}
            className={`mt-3 flex w-full items-center justify-center gap-2 rounded-lg border px-3 py-2 text-[11px] font-semibold uppercase tracking-wider transition-colors ${
              firewallEnabled
                ? 'border-emerald-400/40 bg-emerald-500/10 text-emerald-300 hover:bg-emerald-500/20'
                : 'border-red-400/40 bg-red-500/10 text-red-300 hover:bg-red-500/20'
            }`}
          >
            {firewallEnabled ? (
              <>
                <Shield className="h-3.5 w-3.5" />
                Firewall Active
              </>
            ) : (
              <>
                <ShieldOff className="h-3.5 w-3.5" />
                Firewall Bypassed
              </>
            )}
          </button>
        </div>

        <div className="flex items-center justify-between rounded-xl border border-white/10 bg-white/[0.03] px-3 py-2 text-[11px]">
          <span className="text-slate-500">Gateway</span>
          <span
            className={`inline-flex items-center gap-1.5 font-medium ${
              apiOnline === null ? 'text-slate-400' : apiOnline ? 'text-emerald-300' : 'text-red-300'
            }`}
          >
            <span
              className={`h-1.5 w-1.5 rounded-full ${
                apiOnline === null ? 'bg-slate-500' : apiOnline ? 'bg-emerald-400' : 'bg-red-400'
              }`}
            />
            {apiOnline === null ? 'Checking' : apiOnline ? 'Online' : 'Offline'}
          </span>
        </div>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen text-slate-100">
      <div className="mx-auto flex min-h-screen max-w-[1600px]">
        {/* Desktop sidebar */}
        <aside className="sticky top-0 hidden h-screen w-72 shrink-0 border-r border-white/10 bg-obsidian-900/70 backdrop-blur-xl lg:block">
          {sidebar}
        </aside>

        {/* Mobile drawer */}
        {sidebarOpen && (
          <div className="fixed inset-0 z-50 lg:hidden">
            <div
              className="absolute inset-0 bg-black/60 backdrop-blur-sm"
              onClick={() => setSidebarOpen(false)}
            />
            <aside className="relative h-full w-72 border-r border-white/10 bg-obsidian-900">
              <button
                type="button"
                onClick={() => setSidebarOpen(false)}
                className="absolute right-3 top-4 rounded-lg p-1.5 text-slate-400 hover:bg-white/10 hover:text-white"
                aria-label="Close navigation"
              >
                <X className="h-4 w-4" />
              </button>
              {sidebar}
            </aside>
          </div>
        )}

        <div className="flex min-w-0 flex-1 flex-col">
          <header className="sticky top-0 z-40 border-b border-white/10 bg-obsidian-950/70 backdrop-blur-xl">
            <div className="flex h-16 items-center justify-between gap-4 px-4 sm:px-6 lg:px-8">
              <div className="flex items-center gap-3">
                <button
                  type="button"
                  onClick={() => setSidebarOpen(true)}
                  className="rounded-lg border border-white/10 p-2 text-slate-300 hover:bg-white/5 lg:hidden"
                  aria-label="Open navigation"
                >
                  <Menu className="h-4 w-4" />
                </button>
                <div>
                  <h1 className="text-sm font-semibold text-white sm:text-base">{active.label}</h1>
                  <p className="hidden text-[11px] text-slate-500 sm:block">
                    LeashGuard zero-trust console · {active.hint}
                  </p>
                </div>
              </div>

              <div className="flex items-center gap-2.5">
                <span
                  className={`hidden items-center gap-1.5 rounded-full border px-3 py-1 text-[11px] font-medium sm:inline-flex ${
                    apiOnline
                      ? 'border-emerald-400/40 bg-emerald-500/10 text-emerald-300'
                      : 'border-white/10 bg-white/[0.04] text-slate-400'
                  }`}
                >
                  <span
                    className={`h-1.5 w-1.5 rounded-full ${apiOnline ? 'bg-emerald-400' : 'bg-slate-500'}`}
                  />
                  {apiOnline === null ? 'Checking API' : apiOnline ? 'API Online' : 'API Offline'}
                </span>

                <button
                  type="button"
                  onClick={() => setFirewallEnabled((prev) => !prev)}
                  className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-[11px] font-semibold uppercase tracking-wider transition-colors ${
                    firewallEnabled
                      ? 'border-emerald-400/40 bg-emerald-500/10 text-emerald-300 hover:bg-emerald-500/20'
                      : 'border-red-400/40 bg-red-500/10 text-red-300 hover:bg-red-500/20'
                  }`}
                >
                  {firewallEnabled ? <Shield className="h-3.5 w-3.5" /> : <ShieldOff className="h-3.5 w-3.5" />}
                  <span className="hidden sm:inline">{firewallEnabled ? 'Protected' : 'Bypassed'}</span>
                </button>

                <div
                  className="flex h-8 w-8 items-center justify-center rounded-full bg-gradient-to-br from-violet-500 to-cyan-500 text-xs font-semibold text-white"
                  title={`Signed in as ${operator}`}
                >
                  LG
                </div>

                <button
                  type="button"
                  onClick={() => setOperator(null)}
                  title={`Signed in as ${operator}`}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-white/10 px-2.5 py-1.5 text-xs text-slate-300 transition-colors hover:bg-white/5 hover:text-white"
                >
                  <LogOut className="h-3.5 w-3.5" />
                  <span className="hidden lg:inline">Sign Out</span>
                </button>
              </div>
            </div>
          </header>

          <main className="flex-1 px-4 py-6 sm:px-6 lg:px-8 lg:py-8">
            {activeTab === 'overview' && (
              <OverviewView contract={contract} firewallEnabled={firewallEnabled} onNavigate={navigate} />
            )}
            {activeTab === 'landing' && (
              <LandingView firewallEnabled={firewallEnabled} contract={contract} onNavigate={navigate} />
            )}
            {activeTab === 'contract' && <ContractView contract={contract} onChange={setContract} />}
            {activeTab === 'sandbox' && (
              <SandboxView contract={contract} firewallEnabled={firewallEnabled} />
            )}
            {activeTab === 'benchmarks' && <BenchmarksView />}
            {activeTab === 'stories' && <StoriesView />}
          </main>
        </div>
      </div>
    </div>
  );
}
