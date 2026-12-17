import { useState } from 'react';
import { Shield, ShieldOff, FileText, Terminal, BarChart3 } from 'lucide-react';
import BenchmarksView from './views/BenchmarksView';

type Tab = 'contract' | 'sandbox' | 'benchmarks';

export default function App() {
  const [activeTab, setActiveTab] = useState<Tab>('contract');
  const [firewallEnabled, setFirewallEnabled] = useState<boolean>(true);

  const tabs: { id: Tab; label: string; icon: typeof FileText }[] = [
    { id: 'contract', label: 'Contract', icon: FileText },
    { id: 'sandbox', label: 'Judge Sandbox', icon: Terminal },
    { id: 'benchmarks', label: 'Benchmarks', icon: BarChart3 },
  ];

  return (
    <div className="min-h-screen flex flex-col bg-slate-50 text-slate-900">
      <header className="bg-arctic-shell text-white border-b border-slate-800">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 h-16 flex items-center justify-between">
          <div className="flex items-center gap-8">
            <div className="flex items-center gap-2.5">
              <Shield className="w-6 h-6 text-arctic-highlight" />
              <span className="font-semibold text-lg tracking-tight">LeashGuard</span>
              <span className="text-xs px-2 py-0.5 rounded bg-slate-800 text-slate-300 border border-slate-700">
                Zero-Trust Console
              </span>
            </div>

            <nav className="flex items-center gap-1 h-16">
              {tabs.map(({ id, label, icon: Icon }) => {
                const isActive = activeTab === id;
                return (
                  <button
                    key={id}
                    type="button"
                    onClick={() => setActiveTab(id)}
                    className={`h-full px-4 flex items-center gap-2 text-sm font-medium border-b-2 transition-colors ${
                      isActive
                        ? 'border-arctic-accent text-white'
                        : 'border-transparent text-slate-400 hover:text-slate-200 hover:border-slate-700'
                    }`}
                  >
                    <Icon className="w-4 h-4" />
                    {label}
                  </button>
                );
              })}
            </nav>
          </div>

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
        </div>
      </header>

      <main className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 lg:px-8 py-8">
        {activeTab === 'benchmarks' ? (
          <BenchmarksView />
        ) : (
          <div className="bg-arctic-tint border border-arctic-accent/30 rounded-lg p-6">
            <div className="flex items-center justify-between mb-4">
              <h1 className="text-lg font-semibold text-arctic-shell">
                {activeTab === 'contract' && 'Capability Contract'}
                {activeTab === 'sandbox' && 'Judge Sandbox & Attack Trail'}
              </h1>
              <div className="flex items-center gap-2 text-xs font-medium">
                <span className="px-2.5 py-1 rounded bg-semantic-allow text-white">ALLOW</span>
                <span className="px-2.5 py-1 rounded bg-semantic-escalate text-white">ESCALATE</span>
                <span className="px-2.5 py-1 rounded bg-semantic-deny text-white">DENY</span>
              </div>
            </div>
            <p className="text-sm text-slate-600">
              Frontend scaffold initialized with the Arctic Zero-Trust theme and{' '}
              <code className="px-1.5 py-0.5 rounded bg-white border border-slate-200 text-arctic-accent">
                /api
              </code>{' '}
              proxy to <code className="px-1.5 py-0.5 rounded bg-white border border-slate-200">http://localhost:8000</code>.
            </p>
          </div>
        )}
      </main>
    </div>
  );
}
