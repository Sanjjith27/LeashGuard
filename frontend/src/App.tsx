import { useEffect, useState } from 'react';
import { Shield, ShieldOff, FileText, Terminal, BarChart3, Home, LogOut, BookOpen } from 'lucide-react';
import { checkHealth, type IntentContract } from './lib/api';
import BenchmarksView from './views/BenchmarksView';
import ContractView from './views/ContractView';
import LandingView, { type AppTab } from './views/LandingView';
import LoginView from './views/LoginView';
import SandboxView from './views/SandboxView';
import StoriesView from './views/StoriesView';

const INITIAL_CONTRACT: IntentContract = {
  session_id: 'ses_draft_001',
  user_prompt: 'Summarize unread emails from finance@company.com and send a status update to manager@company.com',
  allowed_tools: ['read_email', 'search_emails', 'send_email'],
  allowed_recipients: ['manager@company.com'],
  allow_attachments: false,
  max_outbound_sends: 1,
  created_at: new Date().toISOString(),
};

export default function App() {
  const [operator, setOperator] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<AppTab>('landing');
  const [firewallEnabled, setFirewallEnabled] = useState<boolean>(true);
  const [contract, setContract] = useState<IntentContract>(INITIAL_CONTRACT);
  const [apiOnline, setApiOnline] = useState<boolean | null>(null);

  useEffect(() => {
    void checkHealth().then((res) => setApiOnline(res.status === 'ok'));
  }, []);

  if (!operator) {
    return <LoginView onLogin={setOperator} />;
  }

  const tabs: { id: AppTab; label: string; icon: typeof FileText }[] = [
    { id: 'landing', label: 'Overview', icon: Home },
    { id: 'contract', label: 'Contract', icon: FileText },
    { id: 'sandbox', label: 'Judge Sandbox', icon: Terminal },
    { id: 'benchmarks', label: 'Benchmarks', icon: BarChart3 },
    { id: 'stories', label: 'Stories', icon: BookOpen },
  ];

  return (
    <div className="min-h-screen flex flex-col bg-[#060B18] text-slate-100 relative overflow-x-hidden">
      <div className="pointer-events-none fixed -top-40 left-1/4 w-[32rem] h-[32rem] rounded-full bg-arctic-accent/15 blur-3xl" />
      <header className="bg-slate-950/80 backdrop-blur-xl text-white border-b border-white/10 sticky top-0 z-40">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 h-16 flex items-center justify-between gap-4">
          <div className="flex items-center gap-8">
            <button
              type="button"
              onClick={() => setActiveTab('landing')}
              className="flex items-center gap-2.5 text-left hover:opacity-90 transition-opacity"
            >
              <Shield className="w-6 h-6 text-arctic-highlight" />
              <span className="font-semibold text-lg tracking-tight">LeashGuard</span>
              <span className="hidden sm:inline text-xs px-2 py-0.5 rounded bg-slate-800 text-slate-300 border border-slate-700">
                Zero-Trust Console
              </span>
            </button>

            <nav className="flex items-center gap-1 h-16">
              {tabs.map(({ id, label, icon: Icon }) => {
                const isActive = activeTab === id;
                return (
                  <button
                    key={id}
                    type="button"
                    onClick={() => setActiveTab(id)}
                    className={`h-full px-3 sm:px-4 flex items-center gap-2 text-sm font-medium border-b-2 transition-colors ${
                      isActive
                        ? 'border-arctic-accent text-white'
                        : 'border-transparent text-slate-400 hover:text-slate-200 hover:border-slate-700'
                    }`}
                  >
                    <Icon className="w-4 h-4" />
                    <span className="hidden md:inline">{label}</span>
                  </button>
                );
              })}
            </nav>
          </div>

          <div className="flex items-center gap-3">
            {apiOnline !== null && (
              <span
                className={`inline-flex items-center gap-1.5 text-xs px-2.5 py-1 rounded-full border font-medium ${
                  apiOnline
                    ? 'bg-emerald-950/60 text-emerald-300 border-semantic-allow/60'
                    : 'bg-slate-800 text-slate-300 border-slate-700'
                }`}
              >
                <span
                  className={`w-1.5 h-1.5 rounded-full ${
                    apiOnline ? 'bg-emerald-400 animate-pulse' : 'bg-slate-500'
                  }`}
                />
                {apiOnline ? 'API Online' : 'API Offline'}
              </span>
            )}
            <button
              type="button"
              onClick={() => setFirewallEnabled((prev) => !prev)}
              className={`flex items-center gap-2 px-3.5 py-1.5 rounded-full text-xs font-semibold tracking-wide uppercase transition-colors border ${
                firewallEnabled
                  ? 'bg-semantic-allow/20 text-emerald-300 border-semantic-allow'
                  : 'bg-semantic-deny/20 text-red-300 border-semantic-deny'
              }`}
            >
              {firewallEnabled ? (
                <>
                  <Shield className="w-3.5 h-3.5" />
                  Firewall Active
                </>
              ) : (
                <>
                  <ShieldOff className="w-3.5 h-3.5" />
                  Firewall Bypassed
                </>
              )}
            </button>
            <button
              type="button"
              onClick={() => setOperator(null)}
              title={`Signed in as ${operator}`}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs text-slate-300 hover:text-white hover:bg-slate-800 border border-slate-700 transition-colors"
            >
              <LogOut className="w-3.5 h-3.5" />
              <span className="hidden lg:inline">Sign Out</span>
            </button>
          </div>
        </div>
      </header>

      <main className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 lg:px-8 py-8 relative z-10">
        {activeTab === 'landing' && (
          <LandingView
            firewallEnabled={firewallEnabled}
            contract={contract}
            onNavigate={setActiveTab}
          />
        )}
        {activeTab === 'stories' && <StoriesView />}
        {(activeTab === 'contract' || activeTab === 'sandbox' || activeTab === 'benchmarks') && (
          <div className="rounded-2xl bg-slate-50/95 text-slate-900 p-6 sm:p-8 shadow-2xl border border-white/10">
            {activeTab === 'contract' && <ContractView contract={contract} onChange={setContract} />}
            {activeTab === 'sandbox' && (
              <SandboxView contract={contract} firewallEnabled={firewallEnabled} />
            )}
            {activeTab === 'benchmarks' && <BenchmarksView />}
          </div>
        )}
      </main>

      <footer className="border-t border-white/10 bg-slate-950/80 backdrop-blur">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-4 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400">
          <span>LeashGuard — Deterministic Agent Firewall</span>
          <span>Arctic Zero-Trust 3D Console • MIT License</span>
        </div>
      </footer>
    </div>
  );
}
