import { useState } from 'react';
import {
  ArrowRight,
  Check,
  Eye,
  EyeOff,
  Loader2,
  Lock,
  Mail,
  User,
  UserPlus,
} from 'lucide-react';
import AuthShell from '../components/AuthShell';
import { setStoredToken, signupUser, type AuthUser } from '../lib/api';
import { PASSWORD_RULES, passwordMeetsAll } from '../lib/format';

interface SignupViewProps {
  onLogin: (user: AuthUser) => void;
  onNavigate: (to: string) => void;
}

export default function SignupView({ onLogin, onNavigate }: SignupViewProps) {
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [showPass, setShowPass] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const metCount = PASSWORD_RULES.filter((rule) => rule.test(password)).length;
  const allMet = passwordMeetsAll(password);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (submitting) return;
    setError(null);
    if (name.trim().length < 2) {
      setError('Enter your full name (at least 2 characters).');
      return;
    }
    if (!email.trim() || !email.includes('@')) {
      setError('Enter a valid email address, like name@example.com.');
      return;
    }
    if (!allMet) {
      setError('Your password must meet every rule in the checklist.');
      return;
    }
    if (password !== confirm) {
      setError('The passwords do not match.');
      return;
    }
    setSubmitting(true);
    const res = await signupUser(name.trim(), email.trim(), password);
    setSubmitting(false);
    if (res.status === 'ok' && res.data) {
      setStoredToken(res.data.token);
      onLogin(res.data.user);
      return;
    }
    setError(res.message ?? 'Could not create the account.');
  }

  return (
    <AuthShell
      kicker="Create operator account"
      title={
        <>
          Own the leash on <span className="serif-accent text-clay-500">every tool call.</span>
        </>
      }
      subtitle="Create an operator account to compile capability contracts, approve escalated actions and keep an immutable audit trail of your agents."
      points={[
        'Free and open source under the MIT license',
        'Sessions are local-first: everything lives in your SQLite database',
        'Password reset flow with one-time codes built in',
      ]}
      onHome={() => onNavigate('/')}
    >
      <div className="space-y-5">
        <div>
          <h2 className="text-xl font-semibold tracking-tight text-ink">Create your account</h2>
          <p className="mt-1 text-sm text-ink-muted">Start running protected agent sessions in seconds.</p>
        </div>

        <form onSubmit={(e) => void handleSubmit(e)} noValidate className="space-y-4">
          <label className="block space-y-1.5" htmlFor="signup-name">
            <span className="field-label">Full name</span>
            <div className="relative">
              <User className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-ink-faint" />
              <input
                id="signup-name"
                type="text"
                autoComplete="name"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="Priya Nair"
                className="field-input pl-9"
              />
            </div>
          </label>

          <label className="block space-y-1.5" htmlFor="signup-email">
            <span className="field-label">Email address</span>
            <div className="relative">
              <Mail className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-ink-faint" />
              <input
                id="signup-email"
                type="email"
                autoComplete="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="you@company.com"
                className="field-input pl-9"
              />
            </div>
          </label>

          <label className="block space-y-1.5" htmlFor="signup-password">
            <span className="field-label">Password</span>
            <div className="relative">
              <Lock className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-ink-faint" />
              <input
                id="signup-password"
                type={showPass ? 'text' : 'password'}
                autoComplete="new-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Create a strong password"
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
          </label>

          <div className="space-y-2">
            <div className="h-1.5 w-full overflow-hidden rounded-full bg-canvas-deep">
              <div
                style={{ width: `${(metCount / PASSWORD_RULES.length) * 100}%` }}
                className={`h-full rounded-full transition-all duration-300 ${
                  allMet ? 'bg-allow' : metCount >= 3 ? 'bg-clay-400' : 'bg-deny/60'
                }`}
              />
            </div>
            <ul className="grid grid-cols-1 gap-x-3 gap-y-1 text-[11px] text-ink-muted sm:grid-cols-2">
              {PASSWORD_RULES.map((rule) => {
                const met = rule.test(password);
                return (
                  <li key={rule.key} className={`flex items-center gap-1.5 ${met ? 'text-allow' : ''}`}>
                    <span
                      className={`flex h-3.5 w-3.5 items-center justify-center rounded-full border text-[8px] ${
                        met ? 'border-allow/30 bg-allow-soft' : 'border-line-strong'
                      }`}
                    >
                      {met ? <Check className="h-2.5 w-2.5" /> : null}
                    </span>
                    {rule.label}
                  </li>
                );
              })}
            </ul>
          </div>

          <div className="block space-y-1.5">
            <label htmlFor="signup-confirm" className="field-label">
              Confirm password
            </label>
            <input
              id="signup-confirm"
              type={showPass ? 'text' : 'password'}
              autoComplete="new-password"
              value={confirm}
              onChange={(e) => setConfirm(e.target.value)}
              placeholder="Repeat your password"
              className="field-input"
            />
            {confirm.length > 0 && (
              <span className={`block text-[11px] ${password === confirm ? 'text-allow' : 'text-deny'}`}>
                {password === confirm ? 'Passwords match.' : 'Passwords do not match yet.'}
              </span>
            )}
          </div>

          {error && (
            <p role="alert" className="rounded-xl border border-deny/20 bg-deny-soft px-3.5 py-2.5 text-xs text-deny">
              {error}
            </p>
          )}

          <button type="submit" disabled={submitting} className="btn-primary w-full py-3">
            {submitting ? <Loader2 className="h-4 w-4 animate-spin" /> : <UserPlus className="h-4 w-4" />}
            {submitting ? 'Creating account...' : 'Create account'}
            {!submitting && <ArrowRight className="h-4 w-4" />}
          </button>
        </form>

        <p className="border-t border-line pt-4 text-center text-xs text-ink-muted">
          Already have an account?{' '}
          <button
            type="button"
            onClick={() => onNavigate('/login')}
            className="font-semibold text-pine-700 hover:underline"
          >
            Sign in
          </button>
        </p>
      </div>
    </AuthShell>
  );
}
