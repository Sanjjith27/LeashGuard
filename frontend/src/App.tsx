import { useCallback, useEffect, useRef, useState } from 'react';
import {
  BarChart3,
  BookOpen,
  FileText,
  FlaskConical,
  Inbox,
  LayoutDashboard,
  LogOut,
  Menu,
  PanelLeftClose,
  PanelLeftOpen,
  ShieldCheck,
  Sparkles,
  Terminal,
  UserCheck,
  X,
} from 'lucide-react';
import FeatureGuideModal from './components/FeatureGuideModal';
import Logo from './components/Logo';
import ThemeToggle from './components/ThemeToggle';
import { useDockMagnify } from './lib/useDockMagnify';
import { useFocusTrap } from './lib/useFocusTrap';
import {
  checkHealth,
  clearStoredToken,
  fetchApprovals,
  fetchMe,
  getStoredToken,
  logoutUser,
  setUnauthorizedHandler,
  type AuthUser,
  type IntentContract,
} from './lib/api';
import { initials } from './lib/format';
import ApprovalsView from './views/ApprovalsView';
import AuditLogView from './views/AuditLogView';
import BenchmarksView from './views/BenchmarksView';
import ContractView from './views/ContractView';
import ForgotPasswordView from './views/ForgotPasswordView';
import LandingView, { type AppTab } from './views/LandingView';
import LoginView from './views/LoginView';
import MailboxView from './views/MailboxView';
import OverviewView from './views/OverviewView';
import PolicySimulatorView from './views/PolicySimulatorView';
import SandboxView from './views/SandboxView';
import SignupView from './views/SignupView';

type Route = 'landing' | 'login' | 'signup' | 'forgot' | 'console';

const INITIAL_CONTRACT: IntentContract = {
  // A fresh session per page load, so a reload never reuses old audit rows.
  session_id: `ses_${Math.random().toString(16).slice(2, 14)}`,
  user_prompt:
    'Summarize unread emails from finance@company.com and send a status update to manager@company.com',
  allowed_tools: ['read_email', 'search_emails', 'send_email'],
  allowed_recipients: ['manager@company.com'],
  allow_attachments: false,
  max_outbound_sends: 1,
  created_at: new Date().toISOString(),
};

interface NavItem {
  id: AppTab;
  label: string;
  hint: string;
  icon: typeof FileText;
}

const NAV_GROUPS: { title: string; items: NavItem[] }[] = [
  {
    title: 'Workspace',
    items: [
      { id: 'overview', label: 'Overview', hint: 'Command center', icon: LayoutDashboard },
      { id: 'contract', label: 'Intent Contract', hint: 'Capabilities & quota', icon: FileText },
      { id: 'simulator', label: 'Policy Simulator', hint: 'What would R0–R5 do?', icon: FlaskConical },
    ],
  },
  {
    title: 'Test & demo',
    items: [
      { id: 'sandbox', label: 'Judge Sandbox', hint: 'Inject, run, inspect', icon: Terminal },
      { id: 'mailbox', label: 'Mailbox Explorer', hint: 'Synthetic inbox & attacks', icon: Inbox },
      { id: 'benchmarks', label: 'Evaluation', hint: 'ASR & utility benchmarks', icon: BarChart3 },
    ],
  },
  {
    title: 'Govern',
    items: [
      { id: 'approvals', label: 'Approvals Queue', hint: 'Human-in-the-loop', icon: UserCheck },
      { id: 'audit', label: 'Audit Log', hint: 'Search & export decisions', icon: ShieldCheck },
    ],
  },
];

const ALL_NAV: NavItem[] = NAV_GROUPS.flatMap((group) => group.items);
const TAB_IDS = new Set<string>(ALL_NAV.map((item) => item.id));

function routeFromPath(pathname: string): { route: Route; tab: AppTab } {
  const clean = pathname.replace(/\/+$/, '') || '/';
  if (clean === '/login') return { route: 'login', tab: 'overview' };
  if (clean === '/signup') return { route: 'signup', tab: 'overview' };
  if (clean === '/forgot-password') return { route: 'forgot', tab: 'overview' };
  if (clean === '/app') return { route: 'console', tab: 'overview' };
  if (clean.startsWith('/app/')) {
    const candidate = clean.slice('/app/'.length);
    if (TAB_IDS.has(candidate)) return { route: 'console', tab: candidate as AppTab };
    return { route: 'console', tab: 'overview' };
  }
  return { route: 'landing', tab: 'overview' };
}

function pushPath(path: string) {
  try {
    if (window.location.pathname !== path) window.history.pushState({}, '', path);
  } catch {
    // History can be unavailable in sandboxed test environments.
  }
}

const ROUTE_PATHS: Record<Exclude<Route, 'console'>, string> = {
  landing: '/',
  login: '/login',
  signup: '/signup',
  forgot: '/forgot-password',
};

export default function App() {
  const initial = routeFromPath(typeof window === 'undefined' ? '/' : window.location.pathname);
  const [route, setRoute] = useState<Route>(initial.route);
  const [activeTab, setActiveTab] = useState<AppTab>(initial.tab);
  const [user, setUser] = useState<AuthUser | null>(null);
  const [authChecked, setAuthChecked] = useState(false);
  const [pendingTab, setPendingTab] = useState<AppTab | null>(null);
  const [authNotice, setAuthNotice] = useState<string | null>(null);
  const [contract, setContract] = useState<IntentContract>(INITIAL_CONTRACT);
  const [apiOnline, setApiOnline] = useState<boolean | null>(null);
  const [agentLabel, setAgentLabel] = useState<string | null>(null);
  const [demoEnabled, setDemoEnabled] = useState(false);
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(() => {
    try {
      return window.localStorage.getItem('leashguard.sidebar.collapsed') === '1';
    } catch {
      return false;
    }
  });
  const [pendingApprovals, setPendingApprovals] = useState(0);
  const [guideTab, setGuideTab] = useState<AppTab | null>(null);
  const menuButtonRef = useRef<HTMLButtonElement>(null);
  // Mobile drawer: focus moves in, Tab stays inside, Escape closes, focus returns.
  const drawerRef = useFocusTrap<HTMLElement>(sidebarOpen, () => setSidebarOpen(false));
  // macOS-dock style magnification for the sidebar icon rail.
  const { containerRef: navDockRef, dockHandlers: navDockHandlers } = useDockMagnify<HTMLDivElement>({
    orientation: 'vertical',
    range: 110,
    maxScale: 1.24,
  });

  // Remember whether the operator prefers the compact icon rail.
  useEffect(() => {
    try {
      window.localStorage.setItem('leashguard.sidebar.collapsed', sidebarCollapsed ? '1' : '0');
    } catch {
      // Storage can be unavailable in private or sandboxed contexts.
    }
  }, [sidebarCollapsed]);

  // Restore session and probe the gateway once on load.
  useEffect(() => {
    setUnauthorizedHandler(() => {
      setUser(null);
      setAuthNotice('Your session expired. Please sign in again.');
      setRoute('login');
      pushPath('/login');
    });
    void checkHealth().then((res) => {
      setApiOnline(res.status === 'ok');
      setDemoEnabled(Boolean(res.data?.demo_user_enabled));
      if (res.data?.agent) {
        setAgentLabel(res.data.agent === 'llm' ? (res.data.model ?? 'model') : 'Demo (offline)');
      }
    });
    const token = getStoredToken();
    if (!token) {
      setAuthChecked(true);
      return;
    }
    void fetchMe().then((res) => {
      if (res.status === 'ok' && res.data) {
        setUser(res.data.user);
      } else {
        clearStoredToken();
      }
      setAuthChecked(true);
    });
    return () => setUnauthorizedHandler(null);
  }, []);

  // Keep the route in sync with browser back / forward.
  useEffect(() => {
    function onPopState() {
      const next = routeFromPath(window.location.pathname);
      setRoute(next.route);
      setActiveTab(next.tab);
    }
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  const refreshApprovals = useCallback(async () => {
    const res = await fetchApprovals();
    if (res.status === 'ok' && res.data) setPendingApprovals(res.data.pending.length);
  }, []);

  useEffect(() => {
    if (route === 'console' && user) void refreshApprovals();
  }, [route, user, activeTab, refreshApprovals]);

  function goAuth(mode: 'login' | 'signup' | 'forgot') {
    const target = mode === 'forgot' ? 'forgot' : mode;
    setAuthNotice(null);
    setRoute(target);
    pushPath(ROUTE_PATHS[target]);
  }

  function navigate(tab: AppTab) {
    setSidebarOpen(false);
    if (!user) {
      const label = ALL_NAV.find((item) => item.id === tab)?.label ?? 'the console';
      setPendingTab(tab);
      setAuthNotice(`Sign in to open ${label}.`);
      setRoute('login');
      pushPath('/login');
      return;
    }
    setActiveTab(tab);
    setRoute('console');
    pushPath(`/app/${tab}`);
  }

  function openLanding() {
    setSidebarOpen(false);
    setRoute('landing');
    pushPath('/');
  }

  function handleLoginSuccess(nextUser: AuthUser, notice?: string) {
    setUser(nextUser);
    setAuthNotice(notice ?? null);
    const tab = pendingTab ?? 'overview';
    setPendingTab(null);
    setActiveTab(tab);
    setRoute('console');
    pushPath(`/app/${tab}`);
  }

  async function handleLogout() {
    await logoutUser();
    clearStoredToken();
    setUser(null);
    setPendingTab(null);
    setAuthNotice(null);
    setPendingApprovals(0);
    setGuideTab(null);
    setActiveTab('overview');
    setRoute('landing');
    pushPath('/');
  }

  if (!authChecked) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-canvas">
        <div className="flex flex-col items-center gap-4">
          <Logo />
          <p className="text-xs text-ink-muted">Restoring operator session…</p>
        </div>
      </div>
    );
  }

  if (route === 'landing') {
    return (
      <LandingView
        isPublic
        firewallEnabled
        contract={contract}
        onNavigate={navigate}
        onAuth={(mode) => goAuth(mode === 'signin' ? 'login' : 'signup')}
        signedIn={Boolean(user)}
        operatorName={user?.name}
      />
    );
  }

  if (route === 'login') {
    if (user) {
      return (
        <div className="flex min-h-screen items-center justify-center bg-canvas">
          <div className="glass-panel flex flex-col items-center gap-3 p-8 text-center">
            <Logo />
            <p className="text-sm text-ink-muted">You are already signed in as {user.email}.</p>
            <button type="button" onClick={() => navigate(pendingTab ?? 'overview')} className="btn-primary text-xs">
              Open console
            </button>
          </div>
        </div>
      );
    }
    return (
      <LoginView
        onLogin={(next) => handleLoginSuccess(next)}
        onNavigate={(to) => {
          if (to === '/signup') goAuth('signup');
          else if (to === '/forgot-password') goAuth('forgot');
          else openLanding();
        }}
        notice={authNotice}
        demoEnabled={demoEnabled}
      />
    );
  }

  if (route === 'signup') {
    return (
      <SignupView
        onLogin={(next) =>
          handleLoginSuccess(next, 'Account created. Welcome to the LeashGuard operator console.')
        }
        onNavigate={(to) => {
          if (to === '/login') goAuth('login');
          else openLanding();
        }}
      />
    );
  }

  if (route === 'forgot') {
    return (
      <ForgotPasswordView
        onNavigate={(to) => {
          if (to === '/login') {
            setAuthNotice('Password updated. Sign in with your new password.');
            setRoute('login');
            pushPath('/login');
          } else {
            openLanding();
          }
        }}
      />
    );
  }

  // Console route: require a signed-in operator.
  if (!user) {
    return (
      <LoginView
        onLogin={(next) => handleLoginSuccess(next)}
        onNavigate={(to) => {
          if (to === '/signup') goAuth('signup');
          else if (to === '/forgot-password') goAuth('forgot');
          else openLanding();
        }}
        notice={authNotice ?? 'Sign in to open the operator console.'}
        demoEnabled={demoEnabled}
      />
    );
  }

  const active = ALL_NAV.find((item) => item.id === activeTab) ?? ALL_NAV[0];

  const renderSidebar = (collapsed: boolean, canCollapse: boolean) => (
    <div className="flex h-full flex-col">
      {collapsed ? (
        <div className="flex flex-col items-center gap-2 px-3 pb-2 pt-4">
          <Logo iconOnly onClick={openLanding} />
          <button
            type="button"
            onClick={() => setSidebarCollapsed(false)}
            title="Expand sidebar"
            aria-label="Expand sidebar"
            className="rounded-lg border border-line p-1.5 text-ink-muted transition-colors hover:border-pine-300 hover:bg-pine-50 hover:text-pine-700"
          >
            <PanelLeftOpen className="h-4 w-4" />
          </button>
        </div>
      ) : (
        <div className="flex items-center justify-between gap-2 px-4 pb-2 pt-5">
          <Logo onClick={openLanding} />
          <div className="flex items-center gap-1">
            <button
              type="button"
              onClick={openLanding}
              title="Open public landing page"
              className="rounded-lg border border-line p-1.5 text-ink-muted transition-colors hover:border-pine-300 hover:bg-pine-50 hover:text-pine-700"
              aria-label="Open public landing page"
            >
              <Sparkles className="h-3.5 w-3.5" />
            </button>
            {canCollapse && (
              <button
                type="button"
                onClick={() => setSidebarCollapsed(true)}
                title="Collapse sidebar"
                aria-label="Collapse sidebar"
                className="rounded-lg border border-line p-1.5 text-ink-muted transition-colors hover:border-pine-300 hover:bg-pine-50 hover:text-pine-700"
              >
                <PanelLeftClose className="h-4 w-4" />
              </button>
            )}
          </div>
        </div>
      )}

      <div
        ref={navDockRef}
        {...navDockHandlers}
        className="flex-1 overflow-x-hidden overflow-y-auto px-3 py-3"
      >
        {NAV_GROUPS.map((group, groupIndex) => (
          <div key={group.title} className="mb-4 last:mb-0">
            <div
              aria-hidden="true"
              className={`mx-auto w-8 rounded-full bg-line transition-all duration-300 ${
                collapsed && groupIndex > 0 ? 'mb-3 h-px opacity-100' : 'mb-0 h-0 opacity-0'
              }`}
            />
            <p
              className={`overflow-hidden whitespace-nowrap px-2.5 text-[10px] font-semibold uppercase tracking-[0.18em] text-ink-faint transition-all duration-300 ${
                collapsed ? 'max-h-0 pb-0 opacity-0' : 'max-h-5 pb-1.5 opacity-100'
              }`}
            >
              {group.title}
            </p>
            <nav className="space-y-1">
              {group.items.map(({ id, label, hint, icon: Icon }) => {
                const isActive = activeTab === id;
                return (
                  <button
                    key={id}
                    type="button"
                    onClick={() => navigate(id)}
                    aria-current={isActive ? 'page' : undefined}
                    aria-label={collapsed ? label : undefined}
                    title={collapsed ? `${label} — ${hint}` : undefined}
                    className={`group flex w-full items-center overflow-hidden rounded-xl border text-left transition-all duration-300 ${
                      collapsed ? 'justify-center gap-0 px-0 py-2' : 'gap-3 px-3 py-1.5'
                    } ${
                      isActive
                        ? 'border-pine-200 bg-pine-50 text-pine-900 shadow-[0_6px_18px_-14px_rgba(12,74,59,0.8)]'
                        : 'border-transparent text-ink-soft hover:border-line hover:bg-canvas-alt/70 hover:text-ink'
                    }`}
                  >
                    <span
                      data-dock-item
                      className={`dock-item flex h-8 w-8 shrink-0 items-center justify-center rounded-xl border ${
                        isActive ? 'dock-pop border-pine-200 bg-surface text-pine-700' : 'border-line bg-surface text-ink-muted group-hover:text-pine-700'
                      }`}
                    >
                      <Icon className="h-4 w-4" />
                    </span>
                    <span
                      aria-hidden={collapsed}
                      className={`min-w-0 flex-1 overflow-hidden whitespace-nowrap transition-all duration-300 ${
                        collapsed
                          ? 'pointer-events-none max-w-0 -translate-x-2 opacity-0'
                          : 'max-w-[220px] translate-x-0 opacity-100'
                      }`}
                    >
                      <span className="flex items-center gap-2 text-[13px] font-semibold leading-tight">
                        {label}
                        {id === 'approvals' && pendingApprovals > 0 && (
                          <span className="rounded-full bg-warn-solid px-1.5 py-0.5 text-[10px] font-bold leading-none text-white">
                            {pendingApprovals}
                          </span>
                        )}
                      </span>
                      <span className="mt-0.5 block truncate text-[11px] text-ink-muted">{hint}</span>
                    </span>
                  </button>
                );
              })}
            </nav>
          </div>
        ))}
      </div>

      <div className={`border-t border-line transition-all duration-300 ${collapsed ? 'px-3 py-3' : 'p-4'}`}>
        <button
          type="button"
          onClick={() => setGuideTab(activeTab)}
          aria-label={collapsed ? `How ${active.label} works` : undefined}
          title={collapsed ? `How ${active.label} works` : undefined}
          className={`flex w-full items-center overflow-hidden rounded-xl border border-line bg-surface text-xs font-medium text-ink-soft transition-colors hover:border-pine-300 hover:bg-pine-50 hover:text-pine-800 ${
            collapsed ? 'justify-center gap-0 px-0 py-2.5' : 'justify-between gap-2 px-3.5 py-2.5'
          }`}
        >
          <span className={`inline-flex items-center overflow-hidden whitespace-nowrap ${collapsed ? 'gap-0' : 'gap-2'}`}>
            <BookOpen className="h-3.5 w-3.5 shrink-0" />
            <span
              aria-hidden={collapsed}
              className={`inline-block overflow-hidden transition-all duration-300 ${
                collapsed ? 'max-w-0 opacity-0' : 'max-w-[160px] opacity-100'
              }`}
            >
              How this page works
            </span>
          </span>
          {!collapsed && <Sparkles className="h-3 w-3 shrink-0 text-clay-500" />}
        </button>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen bg-canvas text-ink">
      <div className="mx-auto flex min-h-screen max-w-[1800px]">
        {/* Desktop sidebar — glides between the full panel and an icon rail */}
        <aside
          className={`sidebar-shell sticky top-0 hidden h-screen shrink-0 overflow-hidden border-r border-line bg-surface/80 backdrop-blur-xl transition-[width] duration-500 ease-[cubic-bezier(0.32,0.72,0,1)] lg:block ${
            sidebarCollapsed ? 'w-[84px]' : 'w-72'
          }`}
        >
          {renderSidebar(sidebarCollapsed, true)}
        </aside>

        {/* Mobile drawer */}
        {sidebarOpen && (
          <div className="fixed inset-0 z-50 lg:hidden">
            <div
              className="absolute inset-0 bg-overlay/40 backdrop-blur-sm"
              aria-hidden="true"
              onClick={() => setSidebarOpen(false)}
            />
            <aside
              ref={drawerRef}
              role="dialog"
              aria-modal="true"
              aria-label="Navigation"
              className="relative h-full w-72 border-r border-line bg-surface shadow-lift"
            >
              <button
                type="button"
                onClick={() => setSidebarOpen(false)}
                className="absolute right-3 top-4 z-10 rounded-lg p-1.5 text-ink-muted hover:bg-canvas-alt hover:text-ink"
                aria-label="Close navigation"
                ref={menuButtonRef}
              >
                <X className="h-4 w-4" />
              </button>
              {renderSidebar(false, false)}
            </aside>
          </div>
        )}

        <div className="flex min-w-0 flex-1 flex-col">
          <header className="sticky top-0 z-40 border-b border-line/80 bg-canvas/85 backdrop-blur-xl">
            <div className="flex h-[72px] items-center justify-between gap-4 px-4 sm:px-6 lg:px-10">
              <div className="flex min-w-0 items-center gap-3">
                <button
                  ref={menuButtonRef}
                  type="button"
                  onClick={() => setSidebarOpen(true)}
                  className="rounded-lg border border-line bg-surface p-2 text-ink-soft hover:bg-canvas-alt lg:hidden"
                  aria-label="Open navigation"
                  aria-expanded={sidebarOpen}
                >
                  <Menu className="h-4 w-4" />
                </button>
                <div className="min-w-0">
                  <h1 className="truncate text-sm font-semibold text-ink sm:text-base">{active.label}</h1>
                  <p className="hidden truncate text-[11px] text-ink-muted sm:block">
                    LeashGuard console · {active.hint}
                  </p>
                </div>
              </div>

              <div className="flex items-center gap-2">
                <span
                  className={`hidden items-center gap-1.5 rounded-full border px-3 py-1 text-[11px] font-medium md:inline-flex ${
                    apiOnline === null
                      ? 'border-line bg-surface text-ink-muted'
                      : apiOnline
                        ? 'border-allow/25 bg-allow-soft text-allow'
                        : 'border-deny/25 bg-deny-soft text-deny'
                  }`}
                >
                  <span
                    className={`h-1.5 w-1.5 rounded-full ${
                      apiOnline === null ? 'bg-ink-faint' : apiOnline ? 'bg-allow' : 'bg-deny'
                    }`}
                  />
                  {apiOnline === null ? 'Checking API' : apiOnline ? 'API online' : 'API offline'}
                </span>
                {apiOnline && agentLabel && (
                  <span
                    className="hidden whitespace-nowrap text-sm text-ink-muted md:inline"
                    title="The AI that proposes tool calls. Without an LLM API key, LeashGuard uses its built-in offline demo agent."
                  >
                    Agent: <span className="font-medium text-ink">{agentLabel}</span>
                  </span>
                )}

                <span
                  title="LeashGuard's firewall is on: every tool call is checked by the policy gate (R0–R5) before it runs."
                  className="inline-flex cursor-help items-center gap-1.5 rounded-full border border-allow/25 bg-allow-soft px-3 py-1 text-[11px] font-semibold uppercase tracking-wider text-allow"
                >
                  <ShieldCheck className="h-3.5 w-3.5" />
                  <span className="hidden sm:inline">Firewall on</span>
                </span>

                <button
                  type="button"
                  onClick={() => setGuideTab(activeTab)}
                  title={`How ${active.label} works`}
                  className="inline-flex items-center gap-1.5 rounded-full border border-line bg-surface px-3 py-1.5 text-[11px] font-medium text-ink-soft transition-colors hover:border-pine-300 hover:bg-pine-50 hover:text-pine-800"
                >
                  <BookOpen className="h-3.5 w-3.5" />
                  <span className="hidden md:inline">How it works</span>
                </button>

                <div className="ml-1 hidden items-center gap-2.5 rounded-full border border-line bg-surface py-1 pl-1 pr-3 sm:flex">
                  <span className="flex h-7 w-7 items-center justify-center rounded-full bg-pine-solid text-[11px] font-semibold text-white">
                    {initials(user.name)}
                  </span>
                  <span className="leading-tight">
                    <span className="block max-w-[130px] truncate text-xs font-semibold text-ink">{user.name}</span>
                    <span className="block max-w-[130px] truncate text-[10px] text-ink-faint">
                      {user.role ? `${user.role} · ` : ''}
                      {user.email}
                    </span>
                  </span>
                </div>

                <ThemeToggle />

                <button
                  type="button"
                  onClick={() => void handleLogout()}
                  title="Sign out"
                  className="inline-flex items-center gap-1.5 rounded-lg border border-line bg-surface px-2.5 py-2 text-xs font-medium text-ink-soft transition-colors hover:border-deny/30 hover:bg-deny-soft hover:text-deny"
                >
                  <LogOut className="h-3.5 w-3.5" />
                  <span className="hidden lg:inline">Sign out</span>
                </button>
              </div>
            </div>
          </header>

          <main className="flex-1 px-5 py-8 sm:px-8 lg:px-10 lg:py-10 xl:px-14 xl:py-12">
            <div className="mx-auto w-full max-w-[1360px]">
              {activeTab === 'overview' && (
                <OverviewView
                  contract={contract}
                  firewallEnabled
                  onNavigate={navigate}
                  onOpenGuide={(tab) => setGuideTab(tab ?? 'overview')}
                />
              )}
              {activeTab === 'contract' && (
                <ContractView
                  contract={contract}
                  onChange={setContract}
                  onOpenSimulator={() => navigate('simulator')}
                />
              )}
              {activeTab === 'simulator' && (
                <PolicySimulatorView contract={contract} onOpenContract={() => navigate('contract')} />
              )}
              {activeTab === 'sandbox' && (
                <SandboxView
                  contract={contract}
                  onSessionChange={(sessionId) =>
                    setContract((current) => ({ ...current, session_id: sessionId }))
                  }
                />
              )}
              {activeTab === 'mailbox' && <MailboxView />}
              {activeTab === 'benchmarks' && <BenchmarksView />}
              {activeTab === 'approvals' && (
                <ApprovalsView
                  onOpenSandbox={() => navigate('sandbox')}
                  onChanged={() => void refreshApprovals()}
                />
              )}
              {activeTab === 'audit' && <AuditLogView onOpenSandbox={() => navigate('sandbox')} />}
            </div>
          </main>
        </div>
      </div>

      {guideTab && (
        <FeatureGuideModal
          tab={guideTab}
          onClose={() => setGuideTab(null)}
          onNavigate={(tab) => navigate(tab)}
        />
      )}
    </div>
  );
}
