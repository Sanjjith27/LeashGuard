import { useState } from 'react';
import {
  ArrowRight,
  Eye,
  EyeOff,
  KeyRound,
  Loader2,
  Lock,
  Mail,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import AuthShell from '../components/AuthShell';
import { loginUser, setStoredToken, type AuthUser } from '../lib/api';

interface LoginViewProps {
  onLogin: (user: AuthUser) => void;
  onNavigate: (to: string) => void;
  notice?: string | null;
}

const DEMO_EMAIL = 'operator@leashguard.dev';
const DEMO_PASSWORD = 'LeashGuard#2026';

export default function LoginView({ onLogin, onNavigate, notice }: LoginViewProps) {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPass, setShowPass] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (submitting) return;
    setError(null);
    if (!email.trim() || !email.includes('@')) {
      setError('Enter a valid email address, like name@example.com.');
      return;
    }
    if (!password) {
      setError('Enter your password.');
      return;
    }
    setSubmitting(true);
    const res = await loginUser(email.trim(), password);
    setSubmitting(false);
    if (res.status === 'ok' && res.data) {
      setStoredToken(res.data.token);
      onLogin(res.data.user);
      return;
    }
    setError(res.message ?? 'Sign in failed.');
  }

  function fillDemo() {
    setEmail(DEMO_EMAIL);
    setPassword(DEMO_PASSWORD);
    setError(null);
  }

  return (
    <AuthShell
      kicker="Operator access"
      title={
        <>
          Put your agents on a{' '}
          <span className="serif-accent text-pine-700">deterministic leash.</span>
        </>
      }
      subtitle="Sign in to author Intent Contracts, run the red-team sandbox and inspect every decision the gate has made."
      points={[
        'Capability contracts compiled before any untrusted content is read',
        'Taint passports on every address, file and snippet',
        'Immutable audit trail with human-in-the-loop approvals',
      ]}
      onHome={() => onNavigate('/')}
    >
      <div className="space-y-5">
        <div>
          <h2 className="text-xl font-semibold tracking-tight text-ink">Welcome back</h2>
          <p className="mt-1 text-sm text-ink-muted">Sign in to the LeashGuard operator console.</p>
        </div>

        {notice && (
          <div className="flex items-start gap-2 rounded-xl border border-pine-200 bg-pine-50 p-3 text-xs text-pine-800">
            <Sparkles className="mt-0.5 h-3.5 w-3.5 shrink-0" />
            <span>{notice}</span>
          </div>
        )}

        <form onSubmit={(e) => void handleSubmit(e)} noValidate className="space-y-4">
          <label className="block space-y-1.5" htmlFor="login-email">
            <span className="field-label">Email address</span>
            <div className="relative">
              <Mail className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-ink-faint" />
              <input
                id="login-email"
                type="email"
                autoComplete="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="operator@leashguard.dev"
                className="field-input pl-9"
              />
            </div>
          </label>

          <div className="block space-y-1.5">
            <div className="flex items-center justify-between">
              <label htmlFor="login-password" className="field-label">
                Password
              </label>
              <button
                type="button"
                onClick={() => onNavigate('/forgot-password')}
                className="text-xs font-medium text-pine-700 hover:text-pine-600 hover:underline"
              >
                Forgot password?
              </button>
            </div>
            <div className="relative">
              <Lock className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-ink-faint" />
              <input
                id="login-password"
                type={showPass ? 'text' : 'password'}
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Enter your password"
                className="field-input pl-9 pr-10"
              />
              <button
                type="button"
                onClick={() => setShowPass((prev) => !prev)}
                aria-label={showPass ? 'Hide password' : 'Show password'}
                className="absolute right-3 top-1/2 -translate-y-1/2 text-ink-faint transition-colors hover:text-pine-700"
              >
                {showPass ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
              </button>
            </div>
          </div>

          {error && (
            <p role="alert" className="rounded-xl border border-deny/20 bg-deny-soft px-3.5 py-2.5 text-xs text-deny">
              {error}
            </p>
          )}

          <button type="submit" disabled={submitting} className="btn-primary w-full py-3">
            {submitting ? <Loader2 className="h-4 w-4 animate-spin" /> : <ShieldCheck className="h-4 w-4" />}
            {submitting ? 'Signing in...' : 'Sign in'}
            {!submitting && <ArrowRight className="h-4 w-4" />}
          </button>
        </form>

        <button
          type="button"
          onClick={fillDemo}
          className="flex w-full items-center justify-between gap-3 rounded-xl border border-dashed border-line-strong bg-canvas-alt/60 px-3.5 py-2.5 text-left transition-colors hover:border-pine-300 hover:bg-pine-50"
        >
          <span className="flex items-center gap-2 text-xs text-ink-soft">
            <KeyRound className="h-3.5 w-3.5 text-clay-500" />
            <span>
              Demo operator <span className="font-mono text-[11px] text-ink-muted">operator@leashguard.dev</span>
            </span>
          </span>
          <span className="text-[11px] font-semibold text-pine-700">Fill credentials</span>
        </button>

        <p className="border-t border-line pt-4 text-center text-xs text-ink-muted">
          New to LeashGuard?{' '}
          <button
            type="button"
            onClick={() => onNavigate('/signup')}
            className="font-semibold text-pine-700 hover:underline"
          >
            Create an account
          </button>
        </p>
      </div>
    </AuthShell>
  );
}
