import { useEffect, useRef, useState } from 'react';
import { useFocusTrap } from './lib/useFocusTrap';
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
  LogOut,
} from 'lucide-react';
import { checkHealth, type IntentContract } from './lib/api';
import BenchmarksView from './views/BenchmarksView';
import ContractView from './views/ContractView';
import LandingView from './views/LandingView';
import LoginView from './views/LoginView';
import OverviewView from './views/OverviewView';
import SandboxView from './views/SandboxView';

type Tab = 'overview' | 'landing' | 'contract' | 'sandbox' | 'benchmarks';

const INITIAL_CONTRACT: IntentContract = {
  // A fresh session per page load, so a reload never reuses old audit rows.
  session_id: `ses_${Math.random().toString(16).slice(2, 14)}`,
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
];

export default function App() {
  const [operator, setOperator] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<Tab>('overview');
  const [firewallEnabled, setFirewallEnabled] = useState<boolean>(true);
  const [contract, setContract] = useState<IntentContract>(INITIAL_CONTRACT);
  const [apiOnline, setApiOnline] = useState<boolean | null>(null);
  const [agentLabel, setAgentLabel] = useState<string | null>(null);
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const menuButtonRef = useRef<HTMLButtonElement>(null);
  // Mobile drawer: focus moves in, Tab stays inside, Escape closes, focus returns.
  const drawerRef = useFocusTrap<HTMLElement>(sidebarOpen, () => setSidebarOpen(false));

  useEffect(() => {
    void checkHealth().then((res) => {
      setApiOnline(res.status === 'ok');
      if (res.data?.agent) {
        setAgentLabel(res.data.agent === 'llm' ? (res.data.model ?? 'model') : 'scripted stand-in');
      }
    });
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
        <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-cyan-600">
          <Shield className="h-5 w-5 text-white" />
        </div>
        <div>
          <p className="text-base font-semibold tracking-tight text-white">LeashGuard</p>
          <p className="text-xs text-slate-500">Deterministic agent firewall</p>
        </div>
      </div>

      <div>
        <p className="px-2 pb-2 text-xs font-semibold uppercase tracking-[0.2em] text-slate-500">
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
                aria-current={isActive ? 'page' : undefined}
                className={`group flex min-h-[44px] w-full items-center gap-3 rounded-xl px-3 py-2.5 text-left transition-colors ${
                  isActive
                    ? 'border border-white/10 bg-white/[0.06] text-white'
                    : 'border border-transparent text-slate-400 hover:bg-white/[0.04] hover:text-slate-200'
                }`}
              >
                <Icon className={`h-4 w-4 ${isActive ? 'text-cyan-300' : 'text-slate-500 group-hover:text-slate-300'}`} />
                <span className="flex-1">
                  <span className="block text-sm font-medium">{label}</span>
                  <span className="block text-xs text-slate-500">{hint}</span>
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
            Policy gate
          </div>
          <p className="mt-1.5 text-xs leading-relaxed text-slate-500">
            R0–R5 deterministic firewall intercepts every tool call out-of-band.
          </p>
          <button
            type="button"
            role="switch"
            aria-checked={firewallEnabled}
            onClick={() => setFirewallEnabled((prev) => !prev)}
            className={`mt-3 flex min-h-[44px] w-full items-center justify-center gap-2 rounded-lg border px-3 py-2 text-sm font-medium transition-colors duration-150 ${
              firewallEnabled
                ? 'border-emerald-400/40 bg-emerald-500/10 text-emerald-300 hover:bg-emerald-500/20'
                : 'border-red-400/40 bg-red-500/10 text-red-300 hover:bg-red-500/20'
            }`}
          >
            {firewallEnabled ? <Shield className="h-4 w-4" /> : <ShieldOff className="h-4 w-4" />}
            {firewallEnabled ? 'Firewall on' : 'Firewall off'}
          </button>
        </div>

        <div className="flex items-center justify-between rounded-xl border border-white/10 bg-white/[0.03] px-3 py-2 text-xs">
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
      <div className="flex min-h-screen">
        {/* Desktop sidebar */}
        <aside className="sticky top-0 hidden h-screen w-72 shrink-0 border-r border-white/10 bg-obsidian-900 lg:block">
          {sidebar}
        </aside>

        {/* Mobile drawer */}
        {sidebarOpen && (
          <div className="fixed inset-0 z-50 lg:hidden">
            <div
              className="absolute inset-0 bg-black/70"
              aria-hidden="true"
              onClick={() => setSidebarOpen(false)}
            />
            <aside
              ref={drawerRef}
              role="dialog"
              aria-modal="true"
              aria-label="Navigation"
              className="relative h-full w-72 overflow-y-auto border-r border-white/10 bg-obsidian-900"
            >
              <button
                type="button"
                onClick={() => setSidebarOpen(false)}
                className="btn-icon group absolute right-3 top-3 border-transparent"
                aria-label="Close navigation"
              >
                <X className="h-4 w-4" />
                <span className="tooltip" role="tooltip">Close navigation</span>
              </button>
              {sidebar}
            </aside>
          </div>
        )}

        <div className="flex min-w-0 flex-1 flex-col">
          <header className="sticky top-0 z-40 border-b border-white/10 bg-[#0a0f1a]">
            <div className="flex h-16 items-center justify-between gap-4 px-4 sm:px-6 lg:px-8">
              <div className="flex items-center gap-3">
                <button
                  ref={menuButtonRef}
                  type="button"
                  onClick={() => setSidebarOpen(true)}
                  className="btn-icon group lg:hidden"
                  aria-label="Open navigation"
                  aria-expanded={sidebarOpen}
                >
                  <Menu className="h-4 w-4" />
                  <span className="tooltip left-0 translate-x-0" role="tooltip">Open navigation</span>
                </button>
                <div>
                  <h1 className="text-sm font-semibold text-white sm:text-base">{active.label}</h1>
                  <p className="hidden text-xs text-slate-500 sm:block">
                    LeashGuard zero-trust console · {active.hint}
                  </p>
                </div>
              </div>

              <div className="flex items-center gap-2.5">
                <span
                  role="status"
                  className={`hidden items-center gap-2 text-sm sm:inline-flex ${
                    apiOnline ? 'text-emerald-300' : apiOnline === null ? 'text-slate-400' : 'text-red-300'
                  }`}
                >
                  <span
                    aria-hidden="true"
                    className={`h-2 w-2 rounded-full ${
                      apiOnline ? 'bg-emerald-400' : apiOnline === null ? 'bg-slate-500' : 'bg-red-400'
                    }`}
                  />
                  {apiOnline === null ? 'Checking API' : apiOnline ? 'API online' : 'API offline'}
                </span>
                {apiOnline && agentLabel && (
                  <span className="hidden text-sm text-slate-400 md:inline">
                    Agent: <span className="text-slate-200">{agentLabel}</span>
                  </span>
                )}

                <button
                  type="button"
                  role="switch"
                  aria-checked={firewallEnabled}
                  aria-label="Firewall"
                  onClick={() => setFirewallEnabled((prev) => !prev)}
                  className={`group relative inline-flex min-h-[44px] min-w-[44px] items-center justify-center gap-1.5 rounded-xl border px-3 text-sm font-medium transition-colors duration-150 ${
                    firewallEnabled
                      ? 'border-emerald-400/40 bg-emerald-500/10 text-emerald-300 hover:bg-emerald-500/20'
                      : 'border-red-400/40 bg-red-500/10 text-red-300 hover:bg-red-500/20'
                  }`}
                >
                  {firewallEnabled ? <Shield className="h-4 w-4" /> : <ShieldOff className="h-4 w-4" />}
                  <span className="hidden sm:inline">{firewallEnabled ? 'Protected' : 'Bypassed'}</span>
                  <span className="tooltip sm:hidden" role="tooltip">
                    {firewallEnabled ? 'Turn firewall off' : 'Turn firewall on'}
                  </span>
                </button>

                <span className="hidden text-sm text-slate-400 xl:inline">{operator}</span>

                <button
                  type="button"
                  onClick={() => setOperator(null)}
                  aria-label={`Sign out ${operator}`}
                  className="btn-icon group lg:w-auto lg:px-3"
                >
                  <LogOut className="h-4 w-4" />
                  <span className="hidden text-sm lg:ml-2 lg:inline">Sign out</span>
                  <span className="tooltip right-0 left-auto translate-x-0 lg:hidden" role="tooltip">
                    Sign out
                  </span>
                </button>
              </div>
            </div>
          </header>

          <main className="mx-auto w-full max-w-[1280px] flex-1 px-4 py-6 sm:px-6 lg:px-8 lg:py-8">
            {activeTab === 'overview' && (
              <OverviewView contract={contract} firewallEnabled={firewallEnabled} onNavigate={navigate} />
            )}
            {activeTab === 'landing' && (
              <LandingView firewallEnabled={firewallEnabled} contract={contract} onNavigate={navigate} />
            )}
            {activeTab === 'contract' && <ContractView contract={contract} onChange={setContract} />}
            {activeTab === 'sandbox' && (
              <SandboxView
                contract={contract}
                onSessionChange={(sessionId) => setContract((current) => ({ ...current, session_id: sessionId }))}
              />
            )}
            {activeTab === 'benchmarks' && <BenchmarksView />}
          </main>
        </div>
      </div>
    </div>
  );
}
