import { useEffect, useRef, useState } from 'react';
import {
  Shield,
  Mail,
  Lock,
  KeyRound,
  Eye,
  EyeOff,
  ArrowRight,
  CheckCircle2,
  Sparkles,
  Fingerprint,
} from 'lucide-react';

interface LoginViewProps {
  onLogin: (operatorEmail: string) => void;
}

const PASSWORD_RULES = [
  { key: 'len', label: 'At least 8 characters', test: (v: string) => v.length >= 8 },
  { key: 'up', label: 'One uppercase letter', test: (v: string) => /[A-Z]/.test(v) },
  { key: 'low', label: 'One lowercase letter', test: (v: string) => /[a-z]/.test(v) },
  { key: 'num', label: 'One number', test: (v: string) => /\d/.test(v) },
  { key: 'sym', label: 'One special character (like @ # $ !)', test: (v: string) => /[^A-Za-z0-9\s]/.test(v) },
  { key: 'space', label: 'No spaces', test: (v: string) => v.length > 0 && !/\s/.test(v) },
] as const;

export default function LoginView({ onLogin }: LoginViewProps) {
  const [signup, setSignup] = useState(false);
  const [otpMode, setOtpMode] = useState(false);
  const [showPass, setShowPass] = useState(false);

  const [email, setEmail] = useState('');
  const [pass, setPass] = useState('');
  const [confirm, setConfirm] = useState('');

  const [otpEmail, setOtpEmail] = useState('');
  const [otp, setOtp] = useState('');
  const [otpCode, setOtpCode] = useState<string | null>(null);
  const [otpExpires, setOtpExpires] = useState(0);
  const [otpTries, setOtpTries] = useState(0);

  const [msg, setMsg] = useState<{ text: string; good: boolean }>({ text: '', good: false });
  const [tilt, setTilt] = useState({ rx: 0, ry: 0, gx: 50, gy: 50, active: false });

  const emailRef = useRef<HTMLInputElement>(null);
  const otpEmailRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (
      typeof window.matchMedia === 'function' &&
      window.matchMedia('(hover: hover) and (prefers-reduced-motion: no-preference)').matches
    ) {
      const onPointerMove = (e: PointerEvent) => {
        const px = e.clientX / window.innerWidth;
        const py = e.clientY / window.innerHeight;
        setTilt({
          rx: Number(((0.5 - py) * 10).toFixed(2)),
          ry: Number(((px - 0.5) * 10).toFixed(2)),
          gx: Math.round(px * 100),
          gy: Math.round(py * 100),
          active: true,
        });
      };
      window.addEventListener('pointermove', onPointerMove);
      return () => window.removeEventListener('pointermove', onPointerMove);
    }
    return undefined;
  }, []);

  const metCount = PASSWORD_RULES.filter((r) => r.test(pass)).length;
  const allRulesMet = metCount === PASSWORD_RULES.length;

  function switchAuthMode(nextSignup: boolean) {
    setOtpMode(false);
    setSignup(nextSignup);
    setEmail('');
    setPass('');
    setConfirm('');
    setMsg({ text: '', good: false });
  }

  function enterOtpMode(on: boolean) {
    setOtpMode(on);
    setOtpEmail(email);
    setOtp('');
    setOtpCode(null);
    setMsg({ text: '', good: false });
  }

  function handleMainSubmit(e: React.FormEvent) {
    e.preventDefault();
    const validEmail =
      email.trim().length > 0 && (emailRef.current?.checkValidity() ?? email.includes('@'));
    if (!validEmail) {
      setMsg({ text: 'Enter a valid email, like name@example.com.', good: false });
      return;
    }
    if (!pass) {
      setMsg({ text: 'Enter your password.', good: false });
      return;
    }
    if (signup && !allRulesMet) {
      setMsg({ text: 'Your password must meet every rule in the list.', good: false });
      return;
    }
    if (signup && pass !== confirm) {
      setMsg({ text: 'The passwords do not match.', good: false });
      return;
    }

    setMsg({
      text: signup ? 'Account verified. Entering Agent Console...' : 'Signed in. Entering Agent Console...',
      good: true,
    });
    onLogin(email.trim());
  }

  function handleSendOtp() {
    const validEmail =
      otpEmail.trim().length > 0 && (otpEmailRef.current?.checkValidity() ?? otpEmail.includes('@'));
    if (!validEmail) {
      setMsg({ text: 'Enter a valid email first.', good: false });
      return;
    }
    const random = new Uint32Array(1);
    crypto.getRandomValues(random);
    const code = String(100000 + (random[0] % 900000));
    setOtpCode(code);
    setOtpExpires(Date.now() + 5 * 60_000);
    setOtpTries(0);
    setMsg({ text: `Demo OTP: ${code} (valid for 5 minutes)`, good: true });
  }

  function handleOtpSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!otpCode) {
      setMsg({ text: 'Send an OTP first.', good: false });
      return;
    }
    if (Date.now() > otpExpires || otpTries >= 3) {
      setOtpCode(null);
      setMsg({ text: 'OTP expired. Send a new one.', good: false });
      return;
    }
    if (otp !== otpCode) {
      setOtpTries((t) => t + 1);
      setMsg({ text: 'Wrong OTP. Check it and try again.', good: false });
      return;
    }
    setOtpCode(null);
    setMsg({ text: 'OTP verified. Entering Agent Console...', good: true });
    onLogin(otpEmail.trim() || 'otp-operator@leashguard.dev');
  }

  const heading = otpMode ? 'Sign in with OTP' : signup ? 'Create account' : 'Sign in';

  return (
    <div className="min-h-screen bg-[#060B18] text-white flex items-center justify-center p-6 relative overflow-hidden perspective-1200">
      {/* 3D Receding Horizon Grid */}
      <div
        aria-hidden="true"
        style={{ transform: 'rotateX(68deg) translateY(140px) scale(1.75)' }}
        className="pointer-events-none absolute inset-x-0 bottom-0 h-80 bg-arctic-grid opacity-45"
      />
      {/* Volumetric Ambient Orbs */}
      <div className="pointer-events-none absolute -top-32 -left-24 w-[28rem] h-[28rem] rounded-full bg-arctic-accent/25 blur-3xl" />
      <div className="pointer-events-none absolute -bottom-32 -right-24 w-[28rem] h-[28rem] rounded-full bg-cyan-500/20 blur-3xl" />

      <div className="relative z-10 w-full max-w-5xl grid grid-cols-1 lg:grid-cols-12 gap-10 items-center animate-fade-slide">
        {/* Left 3D Brand & Security Stage */}
        <div className="hidden lg:flex lg:col-span-6 flex-col space-y-7 pr-4">
          <div className="inline-flex w-fit items-center gap-2 px-3.5 py-1.5 rounded-full bg-slate-900/80 border border-cyan-400/30 text-xs font-medium text-cyan-300">
            <Sparkles className="w-3.5 h-3.5" />
            <span>Arctic Zero-Trust Gate</span>
          </div>

          <div className="space-y-3">
            <h2 className="text-4xl font-bold tracking-tight leading-tight">
              Access your{' '}
              <span className="text-transparent bg-clip-text bg-gradient-to-r from-cyan-300 to-emerald-300">
                AI agents
              </span>{' '}
              with deterministic control.
            </h2>
            <p className="text-slate-300 text-sm leading-relaxed max-w-md">
              Operator authentication binds invariant I1 on every Intent Contract, isolating
              privileged tools from untrusted prompt injections.
            </p>
          </div>

          {/* 3D Orbital Shield Visual */}
          <div className="flex items-center gap-6 py-2">
            <div className="relative w-28 h-28 flex items-center justify-center preserve-3d shrink-0">
              <div className="absolute inset-0 rounded-full border-2 border-cyan-400/60 animate-orbit-a" />
              <div className="absolute inset-2.5 rounded-full border border-dashed border-emerald-400/60 animate-orbit-b" />
              <div className="animate-float-3d p-3 rounded-2xl bg-slate-900/90 border border-cyan-400/35 shadow-lg">
                <Shield className="w-7 h-7 text-cyan-300" />
              </div>
            </div>
            <div className="space-y-2 text-xs text-slate-300">
              <div className="flex items-center gap-2">
                <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                <span>Pre-read capability contracts</span>
              </div>
              <div className="flex items-center gap-2">
                <Fingerprint className="w-4 h-4 text-cyan-300 shrink-0" />
                <span>Taint provenance tracking (R0–R5)</span>
              </div>
              <div className="flex items-center gap-2">
                <Lock className="w-4 h-4 text-sky-300 shrink-0" />
                <span>Idempotency-protected HITL approvals</span>
              </div>
            </div>
          </div>
        </div>

        {/* Right 3D Glassmorphic Auth Card */}
        <div className="lg:col-span-6 flex justify-center">
          <main
            style={{
              transform: `rotateX(${tilt.rx}deg) rotateY(${tilt.ry}deg)`,
              transformStyle: 'preserve-3d',
            }}
            className="relative w-full max-w-[430px] rounded-2xl bg-slate-900/85 backdrop-blur-2xl border border-cyan-400/25 p-7 sm:p-8 shadow-[0_30px_90px_-15px_rgba(8,145,178,0.45)] transition-transform duration-200 ease-out overflow-hidden"
          >
            <div
              aria-hidden="true"
              style={{
                background: tilt.active
                  ? `radial-gradient(circle at ${tilt.gx}% ${tilt.gy}%, rgba(34, 211, 238, 0.16), transparent 60%)`
                  : 'none',
              }}
              className="pointer-events-none absolute inset-0"
            />

            <div className="relative z-10 space-y-5">
              {/* Top Mode Switcher */}
              {!otpMode && (
                <div className="grid grid-cols-2 gap-1 p-1 rounded-xl bg-slate-950/90 border border-white/10">
                  <button
                    type="button"
                    onClick={() => switchAuthMode(false)}
                    className={`py-2 rounded-lg text-xs font-semibold transition-all ${
                      !signup
                        ? 'bg-arctic-accent text-white shadow-md'
                        : 'text-slate-400 hover:text-white'
                    }`}
                  >
                    Sign in
                  </button>
                  <button
                    type="button"
                    onClick={() => switchAuthMode(true)}
                    className={`py-2 rounded-lg text-xs font-semibold transition-all ${
                      signup
                        ? 'bg-arctic-accent text-white shadow-md'
                        : 'text-slate-400 hover:text-white'
                    }`}
                  >
                    Create account
                  </button>
                </div>
              )}

              <div style={{ transform: 'translateZ(24px)' }}>
                <div className="flex items-center gap-2 lg:hidden mb-2">
                  <Shield className="w-5 h-5 text-cyan-300" />
                  <span className="text-xs font-semibold text-cyan-300">LeashGuard Console</span>
                </div>
                <h1 className="text-2xl font-bold tracking-tight text-white">{heading}</h1>
                <p className="text-xs text-slate-400 mt-1">Access your AI agents.</p>
              </div>

              {!otpMode ? (
                <form
                  onSubmit={handleMainSubmit}
                  noValidate
                  style={{ transform: 'translateZ(16px)' }}
                  className="space-y-4"
                >
                  <label className="block space-y-1.5">
                    <span className="text-xs font-medium text-slate-300">Email ID</span>
                    <div className="relative">
                      <Mail className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                      <input
                        ref={emailRef}
                        id="email"
                        type="email"
                        autoComplete="email"
                        required
                        value={email}
                        onChange={(e) => setEmail(e.target.value)}
                        placeholder="operator@leashguard.dev"
                        className="w-full rounded-xl bg-slate-950/90 border border-slate-700 pl-9 pr-3 py-2.5 text-sm text-white placeholder:text-slate-500 focus:outline-none focus:ring-2 focus:ring-cyan-400"
                      />
                    </div>
                  </label>

                  <label className="block space-y-1.5">
                    <span className="text-xs font-medium text-slate-300">
                      {signup ? 'New password' : 'Password'}
                    </span>
                    <div className="relative">
                      <Lock className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                      <input
                        id="pass"
                        type={showPass ? 'text' : 'password'}
                        autoComplete={signup ? 'new-password' : 'current-password'}
                        required
                        value={pass}
                        onChange={(e) => setPass(e.target.value)}
                        placeholder="••••••••"
                        className="w-full rounded-xl bg-slate-950/90 border border-slate-700 pl-9 pr-10 py-2.5 text-sm text-white placeholder:text-slate-500 focus:outline-none focus:ring-2 focus:ring-cyan-400"
                      />
                      <button
                        type="button"
                        onClick={() => setShowPass((p) => !p)}
                        aria-label={showPass ? 'Hide password' : 'Show password'}
                        className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-cyan-300"
                      >
                        {showPass ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                      </button>
                    </div>
                  </label>

                  {signup && (
                    <div className="space-y-3 pt-1">
                      <div className="space-y-1.5">
                        <div className="h-1.5 w-full rounded-full bg-slate-800 overflow-hidden">
                          <div
                            style={{ width: `${(metCount / PASSWORD_RULES.length) * 100}%` }}
                            className={`h-full transition-all duration-300 ${
                              allRulesMet ? 'bg-emerald-400' : 'bg-cyan-400'
                            }`}
                          />
                        </div>
                        <ul className="grid grid-cols-1 sm:grid-cols-2 gap-1 text-[11px] text-slate-400">
                          {PASSWORD_RULES.map((rule) => {
                            const met = rule.test(pass);
                            return (
                              <li key={rule.key} className={met ? 'text-emerald-300' : ''}>
                                {met ? '✓ ' : '○ '}
                                {rule.label}
                              </li>
                            );
                          })}
                        </ul>
                      </div>

                      <label className="block space-y-1.5">
                        <span className="text-xs font-medium text-slate-300">Confirm password</span>
                        <input
                          id="confirm"
                          type={showPass ? 'text' : 'password'}
                          autoComplete="new-password"
                          value={confirm}
                          onChange={(e) => setConfirm(e.target.value)}
                          placeholder="Repeat password"
                          className="w-full rounded-xl bg-slate-950/90 border border-slate-700 px-3 py-2.5 text-sm text-white placeholder:text-slate-500 focus:outline-none focus:ring-2 focus:ring-cyan-400"
                        />
                      </label>
                    </div>
                  )}

                  <button
                    type="submit"
                    className="w-full inline-flex items-center justify-center gap-2 px-4 py-3 rounded-xl text-sm font-semibold bg-gradient-to-r from-arctic-accent to-cyan-500 hover:from-cyan-500 hover:to-arctic-highlight text-white shadow-lg shadow-cyan-950/60 active:translate-y-0.5 transition-all"
                  >
                    {signup ? 'Create account' : 'Sign in'}
                    <ArrowRight className="w-4 h-4" />
                  </button>

                  {!signup && (
                    <button
                      type="button"
                      onClick={() => enterOtpMode(true)}
                      className="w-full text-center text-xs text-cyan-300 hover:text-cyan-200 underline pt-1"
                    >
                      Forgot password? Sign in with OTP
                    </button>
                  )}
                </form>
              ) : (
                <form
                  onSubmit={handleOtpSubmit}
                  noValidate
                  style={{ transform: 'translateZ(16px)' }}
                  className="space-y-4"
                >
                  <label className="block space-y-1.5">
                    <span className="text-xs font-medium text-slate-300">Email ID</span>
                    <div className="relative">
                      <Mail className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                      <input
                        ref={otpEmailRef}
                        id="otpEmail"
                        type="email"
                        autoComplete="email"
                        value={otpEmail}
                        onChange={(e) => {
                          setOtpEmail(e.target.value);
                          setOtpCode(null);
                        }}
                        placeholder="operator@leashguard.dev"
                        className="w-full rounded-xl bg-slate-950/90 border border-slate-700 pl-9 pr-3 py-2.5 text-sm text-white placeholder:text-slate-500 focus:outline-none focus:ring-2 focus:ring-cyan-400"
                      />
                    </div>
                  </label>

                  <button
                    type="button"
                    onClick={handleSendOtp}
                    className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-xl text-xs font-semibold bg-slate-800 hover:bg-slate-700 text-cyan-200 border border-cyan-400/30 transition-colors"
                  >
                    <KeyRound className="w-3.5 h-3.5" />
                    Send OTP
                  </button>

                  <label className="block space-y-1.5">
                    <span className="text-xs font-medium text-slate-300">6-digit OTP</span>
                    <input
                      id="otp"
                      inputMode="numeric"
                      maxLength={6}
                      autoComplete="one-time-code"
                      value={otp}
                      onChange={(e) => setOtp(e.target.value)}
                      placeholder="123456"
                      className="w-full rounded-xl bg-slate-950/90 border border-slate-700 px-3 py-2.5 text-sm font-mono tracking-widest text-center text-white placeholder:text-slate-600 focus:outline-none focus:ring-2 focus:ring-cyan-400"
                    />
                  </label>

                  <button
                    type="submit"
                    className="w-full inline-flex items-center justify-center gap-2 px-4 py-3 rounded-xl text-sm font-semibold bg-gradient-to-r from-semantic-allow to-emerald-500 hover:opacity-95 text-white shadow-lg transition-all"
                  >
                    Verify and sign in
                    <ArrowRight className="w-4 h-4" />
                  </button>

                  <button
                    type="button"
                    onClick={() => enterOtpMode(false)}
                    className="w-full text-center text-xs text-cyan-300 hover:text-cyan-200 underline"
                  >
                    Back to password sign in
                  </button>
                </form>
              )}

              <p
                role="status"
                className={`min-h-[1.25rem] text-xs font-medium ${
                  msg.good ? 'text-emerald-300' : 'text-red-300'
                }`}
              >
                {msg.text}
              </p>
            </div>
          </main>
        </div>
      </div>
    </div>
  );
}
