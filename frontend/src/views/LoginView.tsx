import { useEffect, useState } from 'react';
import {
  ArrowLeft,
  ArrowRight,
  CheckCircle2,
  Eye,
  EyeOff,
  KeyRound,
  Loader2,
  Lock,
  Mail,
  RefreshCw,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import AuthShell from '../components/AuthShell';
import OtpInput from '../components/OtpInput';
import {
  loginUser,
  sendEmailOtp,
  setStoredToken,
  verifyEmailOtp,
  type AuthUser,
} from '../lib/api';

interface LoginViewProps {
  onLogin: (user: AuthUser) => void;
  onNavigate: (to: string) => void;
  notice?: string | null;
  demoEnabled?: boolean;
}

const DEMO_EMAIL = 'operator@leashguard.dev';
const DEMO_PASSWORD = 'LeashGuard#2026';

export default function LoginView({
  onLogin,
  onNavigate,
  notice,
  demoEnabled = true,
}: LoginViewProps) {
  const [authMethod, setAuthMethod] = useState<'password' | 'otp'>('password');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [rememberMe, setRememberMe] = useState(true);
  const [showPass, setShowPass] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Email OTP state
  const [otpStep, setOtpStep] = useState<'email' | 'verify'>('email');
  const [otpCode, setOtpCode] = useState('');
  const [cooldown, setCooldown] = useState(0);
  const [otpNotice, setOtpNotice] = useState<string | null>(null);
  const [verifiedMsg, setVerifiedMsg] = useState<string | null>(null);

  useEffect(() => {
    if (cooldown <= 0) return undefined;
    const timer = window.setInterval(() => {
      setCooldown((prev) => (prev > 1 ? prev - 1 : 0));
    }, 1000);
    return () => window.clearInterval(timer);
  }, [cooldown]);

  function switchMethod(method: 'password' | 'otp') {
    setAuthMethod(method);
    setError(null);
    setOtpNotice(null);
    setVerifiedMsg(null);
    if (method === 'otp') {
      setOtpStep('email');
      setOtpCode('');
    }
  }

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
    const res = await loginUser(email.trim(), password, rememberMe);
    setSubmitting(false);
    if (res.status === 'ok' && res.data) {
      setStoredToken(res.data.token, rememberMe);
      onLogin(res.data.user);
      return;
    }
    setError(res.message ?? 'Sign in failed.');
  }

  async function handleSendOtp(e?: React.FormEvent) {
    e?.preventDefault();
    if (submitting) return;
    setError(null);
    setOtpNotice(null);
    setVerifiedMsg(null);
    const cleanEmail = email.trim();
    if (!cleanEmail || !/^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$/.test(cleanEmail)) {
      setError('Enter a valid email address, like name@example.com.');
      return;
    }

    setSubmitting(true);
    const res = await sendEmailOtp(cleanEmail);
    setSubmitting(false);
    if (res.status === 'ok' && res.data) {
      setOtpNotice(res.data.message);
      setCooldown(res.data.cooldown_seconds || 60);
      setOtpCode('');
      setOtpStep('verify');
      return;
    }
    setError(res.message ?? 'Could not send verification OTP.');
  }

  async function handleVerifyOtp(e: React.FormEvent) {
    e.preventDefault();
    if (submitting) return;
    setError(null);
    if (!/^\d{6}$/.test(otpCode)) {
      setError('Enter all 6 digits of the verification code.');
      return;
    }

    setSubmitting(true);
    const res = await verifyEmailOtp(email.trim(), otpCode);
    setSubmitting(false);
    if (res.status === 'ok' && res.data) {
      setVerifiedMsg('Email verified! Entering your LeashGuard console...');
      setStoredToken(res.data.token);
      onLogin(res.data.user);
      return;
    }
    setError(res.message ?? 'Invalid or expired verification code.');
  }

  function fillDemo() {
    setAuthMethod('password');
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

        <div className="grid grid-cols-2 gap-1 rounded-xl border border-line bg-canvas-alt p-1" role="tablist" aria-label="Sign in method">
          <button
            type="button"
            role="tab"
            aria-selected={authMethod === 'password'}
            onClick={() => switchMethod('password')}
            className={`rounded-lg py-2 text-xs font-semibold transition-colors ${
              authMethod === 'password'
                ? 'bg-surface text-ink shadow-sm'
                : 'text-ink-muted hover:text-ink'
            }`}
          >
            Login with Password
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={authMethod === 'otp'}
            onClick={() => switchMethod('otp')}
            className={`rounded-lg py-2 text-xs font-semibold transition-colors ${
              authMethod === 'otp'
                ? 'bg-surface text-ink shadow-sm'
                : 'text-ink-muted hover:text-ink'
            }`}
          >
            Login with OTP
          </button>
        </div>

        {notice && (
          <div className="flex items-start gap-2 rounded-xl border border-pine-200 bg-pine-50 p-3 text-xs text-pine-800">
            <Sparkles className="mt-0.5 h-3.5 w-3.5 shrink-0" />
            <span>{notice}</span>
          </div>
        )}

        {authMethod === 'password' ? (
          <>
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

              <label className="flex cursor-pointer items-center gap-2 text-xs text-ink-soft">
                <input
                  type="checkbox"
                  checked={rememberMe}
                  onChange={(e) => setRememberMe(e.target.checked)}
                  className="h-4 w-4 rounded border-line-strong accent-pine-700"
                />
                <span>Remember me on this device</span>
              </label>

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

            {demoEnabled && (
              <button
                type="button"
                onClick={fillDemo}
                className="flex w-full items-center justify-between gap-3 rounded-xl border border-dashed border-line-strong bg-canvas-alt/60 px-3.5 py-2.5 text-left transition-colors hover:border-pine-300 hover:bg-pine-50"
              >
                <span className="flex items-center gap-2 text-xs text-ink-soft">
                  <KeyRound className="h-3.5 w-3.5 text-clay-500" />
                  <span>
                    Demo operator{' '}
                    <span className="font-mono text-[11px] text-ink-muted">operator@leashguard.dev</span>
                  </span>
                </span>
                <span className="text-[11px] font-semibold text-pine-700">Fill credentials</span>
              </button>
            )}
          </>
        ) : otpStep === 'email' ? (
          <form onSubmit={(e) => void handleSendOtp(e)} noValidate className="space-y-4">
            <label className="block space-y-1.5" htmlFor="otp-login-email">
              <span className="field-label">Email address</span>
              <div className="relative">
                <Mail className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-ink-faint" />
                <input
                  id="otp-login-email"
                  type="email"
                  autoComplete="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="you@company.com"
                  className="field-input pl-9"
                />
              </div>
            </label>

            <p className="text-xs leading-relaxed text-ink-muted">
              We will email a 6-digit one-time verification code to your inbox. It expires in 5 minutes.
            </p>

            {error && (
              <p role="alert" className="rounded-xl border border-deny/20 bg-deny-soft px-3.5 py-2.5 text-xs text-deny">
                {error}
              </p>
            )}

            <button type="submit" disabled={submitting} className="btn-primary w-full py-3">
              {submitting ? <Loader2 className="h-4 w-4 animate-spin" /> : <Mail className="h-4 w-4" />}
              {submitting ? 'Sending OTP...' : 'Send OTP'}
              {!submitting && <ArrowRight className="h-4 w-4" />}
            </button>
          </form>
        ) : (
          <form onSubmit={(e) => void handleVerifyOtp(e)} noValidate className="space-y-4">
            {otpNotice && (
              <p className="rounded-xl border border-pine-200 bg-pine-50 px-3.5 py-2.5 text-xs text-pine-800">
                {otpNotice}
              </p>
            )}

            {verifiedMsg && (
              <p
                role="status"
                className="flex items-center gap-2 rounded-xl border border-allow/25 bg-allow-soft px-3.5 py-2.5 text-xs font-medium text-allow"
              >
                <CheckCircle2 className="h-4 w-4 shrink-0" />
                <span>{verifiedMsg}</span>
              </p>
            )}

            <div className="space-y-2">
              <span className="field-label block">Enter 6-digit verification code</span>
              <OtpInput
                value={otpCode}
                onChange={setOtpCode}
                disabled={submitting || Boolean(verifiedMsg)}
              />
            </div>

            {error && (
              <p role="alert" className="rounded-xl border border-deny/20 bg-deny-soft px-3.5 py-2.5 text-xs text-deny">
                {error}
              </p>
            )}

            <button
              type="submit"
              disabled={submitting || otpCode.length !== 6 || Boolean(verifiedMsg)}
              className="btn-primary w-full py-3"
            >
              {submitting ? <Loader2 className="h-4 w-4 animate-spin" /> : <ShieldCheck className="h-4 w-4" />}
              {submitting ? 'Verifying...' : 'Verify OTP'}
              {!submitting && <ArrowRight className="h-4 w-4" />}
            </button>

            <div className="flex flex-wrap items-center justify-between gap-2 pt-1 text-xs">
              <button
                type="button"
                onClick={() => switchMethod('password')}
                className="inline-flex items-center gap-1 font-medium text-ink-muted hover:text-ink"
              >
                <ArrowLeft className="h-3.5 w-3.5" />
                Back to Password Login
              </button>

              <button
                type="button"
                disabled={submitting || cooldown > 0}
                onClick={() => void handleSendOtp()}
                className="inline-flex items-center gap-1.5 font-semibold text-pine-700 hover:underline disabled:cursor-not-allowed disabled:text-ink-faint disabled:no-underline"
              >
                <RefreshCw className="h-3.5 w-3.5" />
                {cooldown > 0 ? `Resend OTP (${cooldown}s)` : 'Resend OTP'}
              </button>
            </div>
          </form>
        )}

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
