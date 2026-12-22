import { useEffect, useState } from 'react';
import {
  ArrowLeft,
  ArrowRight,
  Check,
  CheckCircle2,
  Eye,
  EyeOff,
  KeyRound,
  Loader2,
  Lock,
  Mail,
  RefreshCw,
  ShieldCheck,
} from 'lucide-react';
import AuthShell from '../components/AuthShell';
import OtpInput from '../components/OtpInput';
import {
  requestPasswordReset,
  resetPassword,
  verifyResetCode,
} from '../lib/api';
import { PASSWORD_RULES, passwordMeetsAll } from '../lib/format';

interface ForgotPasswordViewProps {
  onNavigate: (to: string) => void;
}

type Step = 'email' | 'verify' | 'reset' | 'done';

const STEP_LABELS: { id: Step; label: string }[] = [
  { id: 'email', label: 'Email' },
  { id: 'verify', label: 'Verify code' },
  { id: 'reset', label: 'New password' },
];

export default function ForgotPasswordView({ onNavigate }: ForgotPasswordViewProps) {
  const [step, setStep] = useState<Step>('email');
  const [email, setEmail] = useState('');
  const [code, setCode] = useState('');
  const [devCode, setDevCode] = useState<string | null>(null);
  const [expiresIn, setExpiresIn] = useState<number | null>(null);
  const [resetToken, setResetToken] = useState('');
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [showPass, setShowPass] = useState(false);
  const [showConfirm, setShowConfirm] = useState(false);
  const [cooldown, setCooldown] = useState(0);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    if (cooldown <= 0) return undefined;
    const timer = window.setInterval(() => {
      setCooldown((prev) => (prev > 1 ? prev - 1 : 0));
    }, 1000);
    return () => window.clearInterval(timer);
  }, [cooldown]);

  const metCount = PASSWORD_RULES.filter((rule) => rule.test(password)).length;
  const allMet = passwordMeetsAll(password);
  const stepIndex = STEP_LABELS.findIndex((item) => item.id === step);

  async function handleRequestCode(e: React.FormEvent) {
    e.preventDefault();
    if (submitting) return;
    setError(null);
    setNotice(null);
    if (!email.trim() || !email.includes('@')) {
      setError('Enter the email address linked to your account.');
      return;
    }
    setSubmitting(true);
    const res = await requestPasswordReset(email.trim());
    setSubmitting(false);
    if (res.status === 'ok' && res.data) {
      setNotice(res.data.message);
      setDevCode(res.data.dev_code ?? null);
      setExpiresIn(res.data.expires_in_minutes ?? null);
      setCooldown(res.data.cooldown_seconds ?? 60);
      setCode('');
      setStep('verify');
      return;
    }
    setError(res.message ?? 'Could not request a reset code.');
  }

  async function handleVerify(e: React.FormEvent) {
    e.preventDefault();
    if (submitting) return;
    setError(null);
    if (!/^\d{6}$/.test(code.trim())) {
      setError('Enter the 6-digit code from your reset request.');
      return;
    }
    setSubmitting(true);
    const res = await verifyResetCode(email.trim(), code.trim());
    setSubmitting(false);
    if (res.status === 'ok' && res.data) {
      setResetToken(res.data.reset_token);
      setStep('reset');
      return;
    }
    setError(res.message ?? 'Invalid or expired code.');
  }

  async function handleResetPassword(e: React.FormEvent) {
    e.preventDefault();
    if (submitting) return;
    setError(null);
    if (!allMet) {
      setError('Your new password must meet every rule in the checklist.');
      return;
    }
    if (password !== confirm) {
      setError('The passwords do not match.');
      return;
    }
    setSubmitting(true);
    const res = await resetPassword(email.trim(), resetToken, password);
    setSubmitting(false);
    if (res.status === 'ok') {
      setStep('done');
      return;
    }
    setError(res.message ?? 'Could not reset the password.');
  }

  async function handleResend() {
    if (submitting) return;
    setSubmitting(true);
    setError(null);
    const res = await requestPasswordReset(email.trim());
    setSubmitting(false);
    if (res.status === 'ok' && res.data) {
      setNotice(res.data.message);
      setDevCode(res.data.dev_code ?? null);
      setExpiresIn(res.data.expires_in_minutes ?? null);
      setCooldown(res.data.cooldown_seconds ?? 60);
      setCode('');
      return;
    }
    setError(res.message ?? 'Could not resend the code.');
  }

  return (
    <AuthShell
      kicker="Account recovery"
      title={
        <>
          Back to your console, <span className="serif-accent text-pine-700">safely.</span>
        </>
      }
      subtitle="Request a one-time 6-digit code, verify it, and choose a new password. Every reset invalidates existing sessions."
      points={[
        '6-digit code expires after 10 minutes and locks after 5 wrong attempts',
        'Codes are stored hashed and can only be used once',
        'Resetting your password revokes all active sessions',
      ]}
      onHome={() => onNavigate('/')}
    >
      <div className="space-y-5">
        <div>
          <h2 className="text-xl font-semibold tracking-tight text-ink">Forgot your password?</h2>
          <p className="mt-1 text-sm text-ink-muted">
            No problem. Recover your operator account in three quick steps.
          </p>
        </div>

        {step !== 'done' && (
          <ol className="flex items-center gap-2" aria-label="Password reset progress">
            {STEP_LABELS.map((item, index) => {
              const state = index < stepIndex ? 'done' : index === stepIndex ? 'current' : 'todo';
              return (
                <li key={item.id} className="flex flex-1 items-center gap-2">
                  <span
                    className={`flex h-6 w-6 shrink-0 items-center justify-center rounded-full border text-[11px] font-semibold ${
                      state === 'done'
                        ? 'border-pine-solid bg-pine-solid text-white'
                        : state === 'current'
                          ? 'border-pine-600 bg-pine-50 text-pine-700'
                          : 'border-line-strong bg-canvas-alt text-ink-faint'
                    }`}
                  >
                    {state === 'done' ? <Check className="h-3.5 w-3.5" /> : index + 1}
                  </span>
                  <span
                    className={`hidden text-[11px] font-medium sm:block ${
                      state === 'todo' ? 'text-ink-faint' : 'text-ink-soft'
                    }`}
                  >
                    {item.label}
                  </span>
                  {index < STEP_LABELS.length - 1 && (
                    <span className={`h-px flex-1 ${index < stepIndex ? 'bg-pine-400' : 'bg-line'}`} />
                  )}
                </li>
              );
            })}
          </ol>
        )}

        {step === 'email' && (
          <form onSubmit={(e) => void handleRequestCode(e)} noValidate className="space-y-4">
            <label className="block space-y-1.5" htmlFor="forgot-email">
              <span className="field-label">Account email</span>
              <div className="relative">
                <Mail className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-ink-faint" />
                <input
                  id="forgot-email"
                  type="email"
                  autoComplete="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="you@company.com"
                  className="field-input pl-9"
                />
              </div>
            </label>
            {error && (
              <p role="alert" className="rounded-xl border border-deny/20 bg-deny-soft px-3.5 py-2.5 text-xs text-deny">
                {error}
              </p>
            )}
            <button type="submit" disabled={submitting} className="btn-primary w-full py-3">
              {submitting ? <Loader2 className="h-4 w-4 animate-spin" /> : <KeyRound className="h-4 w-4" />}
              {submitting ? 'Sending code...' : 'Send reset code'}
              {!submitting && <ArrowRight className="h-4 w-4" />}
            </button>
          </form>
        )}

        {step === 'verify' && (
          <form onSubmit={(e) => void handleVerify(e)} noValidate className="space-y-4">
            {notice && (
              <p className="rounded-xl border border-pine-200 bg-pine-50 px-3.5 py-2.5 text-xs text-pine-800">
                {notice}
              </p>
            )}
            {devCode ? (
              <div className="flex items-start gap-2.5 rounded-xl border border-clay-200 bg-clay-50 px-3.5 py-3 text-xs text-clay-700">
                <KeyRound className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                <div>
                  <p className="font-semibold">Local demo delivery</p>
                  <p className="mt-0.5">
                    No mail server is configured, so your one-time code is{' '}
                    <span className="font-mono text-sm font-semibold tracking-widest text-clay-700">{devCode}</span>
                    {expiresIn ? ` (valid for ${expiresIn} minutes).` : '.'}
                  </p>
                </div>
              </div>
            ) : (
              <p className="rounded-xl border border-line bg-canvas-alt/60 px-3.5 py-2.5 text-xs text-ink-muted">
                Enter the 6-digit code issued for{' '}
                <span className="font-mono text-ink-soft">{email.trim()}</span>.
              </p>
            )}

            <div className="space-y-1.5">
              <span className="field-label block">6-digit reset code</span>
              <OtpInput
                value={code}
                onChange={setCode}
                disabled={submitting}
                label="6-digit reset code"
              />
            </div>

            {error && (
              <p role="alert" className="rounded-xl border border-deny/20 bg-deny-soft px-3.5 py-2.5 text-xs text-deny">
                {error}
              </p>
            )}

            <button type="submit" disabled={submitting} className="btn-primary w-full py-3">
              {submitting ? <Loader2 className="h-4 w-4 animate-spin" /> : <ShieldCheck className="h-4 w-4" />}
              {submitting ? 'Verifying...' : 'Verify code'}
              {!submitting && <ArrowRight className="h-4 w-4" />}
            </button>

            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
              <button
                type="button"
                onClick={() => {
                  setStep('email');
                  setError(null);
                  setNotice(null);
                  setDevCode(null);
                }}
                className="inline-flex items-center gap-1 text-ink-muted hover:text-ink"
              >
                <ArrowLeft className="h-3.5 w-3.5" />
                Change email
              </button>
              <button
                type="button"
                onClick={() => void handleResend()}
                disabled={submitting || cooldown > 0}
                className="inline-flex items-center gap-1.5 font-medium text-pine-700 hover:underline disabled:cursor-not-allowed disabled:text-ink-faint disabled:no-underline"
              >
                <RefreshCw className="h-3.5 w-3.5" />
                {cooldown > 0 ? `Resend OTP (${cooldown}s)` : 'Resend OTP'}
              </button>
            </div>
          </form>
        )}

        {step === 'reset' && (
          <form onSubmit={(e) => void handleResetPassword(e)} noValidate className="space-y-4">
            <div className="flex items-center gap-2 rounded-xl border border-allow/20 bg-allow-soft px-3.5 py-2.5 text-xs text-allow">
              <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
              Code verified. Choose a new password for{' '}
              <span className="font-mono">{email.trim()}</span>
            </div>

            <label className="block space-y-1.5" htmlFor="forgot-password">
              <span className="field-label">New password</span>
              <div className="relative">
                <Lock className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-ink-faint" />
                <input
                  id="forgot-password"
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
                  className={`h-full rounded-full transition-all ${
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

            <label className="block space-y-1.5" htmlFor="forgot-confirm">
              <span className="field-label">Confirm new password</span>
              <div className="relative">
                <Lock className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-ink-faint" />
                <input
                  id="forgot-confirm"
                  type={showConfirm ? 'text' : 'password'}
                  autoComplete="new-password"
                  value={confirm}
                  onChange={(e) => setConfirm(e.target.value)}
                  placeholder="Repeat your new password"
                  className="field-input pl-9 pr-10"
                />
                <button
                  type="button"
                  onClick={() => setShowConfirm((prev) => !prev)}
                  aria-label={showConfirm ? 'Hide confirm password' : 'Show confirm password'}
                  className="absolute right-3 top-1/2 -translate-y-1/2 text-ink-faint transition-colors hover:text-pine-700"
                >
                  {showConfirm ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
            </label>

            {error && (
              <p role="alert" className="rounded-xl border border-deny/20 bg-deny-soft px-3.5 py-2.5 text-xs text-deny">
                {error}
              </p>
            )}

            <button type="submit" disabled={submitting} className="btn-primary w-full py-3">
              {submitting ? <Loader2 className="h-4 w-4 animate-spin" /> : <Lock className="h-4 w-4" />}
              {submitting ? 'Updating password...' : 'Update password'}
              {!submitting && <ArrowRight className="h-4 w-4" />}
            </button>
          </form>
        )}

        {step === 'done' && (
          <div className="space-y-4 text-center">
            <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-2xl bg-allow-soft text-allow">
              <CheckCircle2 className="h-6 w-6" />
            </div>
            <div>
              <h3 className="text-base font-semibold text-ink">Password updated</h3>
              <p className="mt-1 text-sm text-ink-muted">
                All previous sessions were signed out. Sign in with your new password to continue.
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('/login')}
              className="btn-primary w-full py-3"
            >
              Back to sign in
              <ArrowRight className="h-4 w-4" />
            </button>
          </div>
        )}

        {step !== 'done' && (
          <p className="border-t border-line pt-4 text-center text-xs text-ink-muted">
            Remembered it?{' '}
            <button
              type="button"
              onClick={() => onNavigate('/login')}
              className="font-semibold text-pine-700 hover:underline"
            >
              Back to sign in
            </button>
          </p>
        )}
      </div>
    </AuthShell>
  );
}
