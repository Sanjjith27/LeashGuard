import { useEffect, useRef, useState } from 'react';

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
  const [tilt, setTilt] = useState({ rx: 0, ry: 0 });
  const emailRef = useRef<HTMLInputElement>(null);
  const otpEmailRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (
      typeof window.matchMedia === 'function' &&
      window.matchMedia('(hover: hover) and (prefers-reduced-motion: no-preference)').matches
    ) {
      const onPointerMove = (e: PointerEvent) => {
        const x = e.clientX / window.innerWidth - 0.5;
        const y = e.clientY / window.innerHeight - 0.5;
        setTilt({ rx: Number((-y * 14).toFixed(2)), ry: Number((x * 14).toFixed(2)) });
      };
      window.addEventListener('pointermove', onPointerMove);
      return () => window.removeEventListener('pointermove', onPointerMove);
    }
    return undefined;
  }, []);

  const allRulesMet = PASSWORD_RULES.every((r) => r.test(pass));

  function handleSwitchMode() {
    setSignup((prev) => !prev);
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
    const validEmail = email.trim().length > 0 && (emailRef.current?.checkValidity() ?? email.includes('@'));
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
    <div
      style={{
        perspective: '1000px',
        backgroundColor: '#111c33',
        backgroundImage:
          'linear-gradient(rgba(255,255,255,0.045) 1px, transparent 1px), linear-gradient(90deg, rgba(255,255,255,0.045) 1px, transparent 1px)',
        backgroundSize: '40px 40px',
      }}
      className="min-h-screen grid place-items-center p-6 overflow-x-hidden font-sans text-[#1d2340]"
    >
      <main
        style={{
          transform: `rotateY(${tilt.ry}deg) rotateX(${tilt.rx}deg)`,
          transformStyle: 'preserve-3d',
          borderTop: '6px solid #1f4fbf',
          boxShadow: '0 30px 60px rgba(0, 0, 0, 0.4)',
        }}
        className="relative z-10 w-full max-w-[400px] bg-white border border-[#dde2ec] rounded-[14px] p-8 transition-transform duration-200 ease-out"
      >
        <h1 style={{ transform: 'translateZ(50px)' }} className="m-0 mb-1 text-[1.6rem] font-bold">
          {heading}
        </h1>
        <p className="m-0 mb-5 text-sm text-[#59607d]">Access your AI agents.</p>

        {!otpMode ? (
          <form onSubmit={handleMainSubmit} noValidate style={{ transform: 'translateZ(25px)' }}>
            <label htmlFor="email" className="block mt-3.5 mb-1.5 font-semibold text-[0.9rem]">
              Email ID
            </label>
            <input
              ref={emailRef}
              id="email"
              type="email"
              autoComplete="email"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              style={{ boxShadow: 'inset 0 2px 5px rgba(40,45,100,0.1)' }}
              className="w-full px-3 py-2.5 border border-[#cbd0e6] rounded-lg bg-white text-[#1d2340] text-base focus-visible:outline focus-visible:outline-[3px] focus-visible:outline-[#1f4fbf] focus-visible:outline-offset-2"
            />

            <label htmlFor="pass" className="block mt-3.5 mb-1.5 font-semibold text-[0.9rem]">
              {signup ? 'New password' : 'Password'}
            </label>
            <input
              id="pass"
              type={showPass ? 'text' : 'password'}
              autoComplete={signup ? 'new-password' : 'current-password'}
              required
              value={pass}
              onChange={(e) => setPass(e.target.value)}
              style={{ boxShadow: 'inset 0 2px 5px rgba(40,45,100,0.1)' }}
              className="w-full px-3 py-2.5 border border-[#cbd0e6] rounded-lg bg-white text-[#1d2340] text-base focus-visible:outline focus-visible:outline-[3px] focus-visible:outline-[#1f4fbf] focus-visible:outline-offset-2"
            />

            {signup && (
              <>
                <ul className="list-none p-0 mt-2.5 text-[0.85rem] text-[#59607d] space-y-0.5">
                  {PASSWORD_RULES.map((rule) => {
                    const met = rule.test(pass);
                    return (
                      <li key={rule.key} className={met ? 'text-[#0f7b55]' : ''}>
                        {met ? '✓ ' : '○ '}
                        {rule.label}
                      </li>
                    );
                  })}
                </ul>

                <div>
                  <label htmlFor="confirm" className="block mt-3.5 mb-1.5 font-semibold text-[0.9rem]">
                    Confirm password
                  </label>
                  <input
                    id="confirm"
                    type={showPass ? 'text' : 'password'}
                    autoComplete="new-password"
                    value={confirm}
                    onChange={(e) => setConfirm(e.target.value)}
                    style={{ boxShadow: 'inset 0 2px 5px rgba(40,45,100,0.1)' }}
                    className="w-full px-3 py-2.5 border border-[#cbd0e6] rounded-lg bg-white text-[#1d2340] text-base focus-visible:outline focus-visible:outline-[3px] focus-visible:outline-[#1f4fbf] focus-visible:outline-offset-2"
                  />
                </div>
              </>
            )}

            <button
              type="button"
              onClick={() => setShowPass((p) => !p)}
              className="block mt-2 bg-transparent border-0 p-0 text-[#1f4fbf] underline text-[0.85rem] cursor-pointer"
            >
              {showPass ? 'Hide password' : 'Show password'}
            </button>

            <button
              type="submit"
              style={{ boxShadow: '0 4px 0 #153782, 0 10px 18px rgba(0,0,0,0.18)' }}
              className="w-full mt-5 p-3 border-0 rounded-lg bg-[#1f4fbf] text-white font-bold cursor-pointer active:translate-y-1 transition-transform"
            >
              {signup ? 'Create account' : 'Sign in'}
            </button>

            {!signup && (
              <button
                type="button"
                onClick={() => enterOtpMode(true)}
                className="block mt-3 bg-transparent border-0 p-0 text-[#1f4fbf] underline text-[0.85rem] cursor-pointer"
              >
                Forgot password? Sign in with OTP
              </button>
            )}
          </form>
        ) : (
          <form onSubmit={handleOtpSubmit} noValidate style={{ transform: 'translateZ(25px)' }}>
            <label htmlFor="otpEmail" className="block mt-3.5 mb-1.5 font-semibold text-[0.9rem]">
              Email ID
            </label>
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
              style={{ boxShadow: 'inset 0 2px 5px rgba(40,45,100,0.1)' }}
              className="w-full px-3 py-2.5 border border-[#cbd0e6] rounded-lg bg-white text-[#1d2340] text-base focus-visible:outline focus-visible:outline-[3px] focus-visible:outline-[#1f4fbf] focus-visible:outline-offset-2"
            />

            <button
              type="button"
              onClick={handleSendOtp}
              style={{ boxShadow: '0 4px 0 #153782, 0 10px 18px rgba(0,0,0,0.18)' }}
              className="w-full mt-5 p-3 border-0 rounded-lg bg-[#1f4fbf] text-white font-bold cursor-pointer active:translate-y-1 transition-transform"
            >
              Send OTP
            </button>

            <label htmlFor="otp" className="block mt-3.5 mb-1.5 font-semibold text-[0.9rem]">
              6-digit OTP
            </label>
            <input
              id="otp"
              inputMode="numeric"
              maxLength={6}
              autoComplete="one-time-code"
              value={otp}
              onChange={(e) => setOtp(e.target.value)}
              style={{ boxShadow: 'inset 0 2px 5px rgba(40,45,100,0.1)' }}
              className="w-full px-3 py-2.5 border border-[#cbd0e6] rounded-lg bg-white text-[#1d2340] text-base focus-visible:outline focus-visible:outline-[3px] focus-visible:outline-[#1f4fbf] focus-visible:outline-offset-2"
            />

            <button
              type="submit"
              style={{ boxShadow: '0 4px 0 #153782, 0 10px 18px rgba(0,0,0,0.18)' }}
              className="w-full mt-5 p-3 border-0 rounded-lg bg-[#1f4fbf] text-white font-bold cursor-pointer active:translate-y-1 transition-transform"
            >
              Verify and sign in
            </button>

            <button
              type="button"
              onClick={() => enterOtpMode(false)}
              className="block mt-3 bg-transparent border-0 p-0 text-[#1f4fbf] underline text-[0.85rem] cursor-pointer"
            >
              Back to password sign in
            </button>
          </form>
        )}

        <p
          role="status"
          className={`min-h-[1.2em] my-3 text-sm ${msg.good ? 'text-[#0f7b55]' : 'text-[#b3261e]'}`}
        >
          {msg.text}
        </p>

        {!otpMode && (
          <div className="text-sm">
            <span>{signup ? 'Already have an account?' : 'New here?'}</span>{' '}
            <button
              type="button"
              onClick={handleSwitchMode}
              className="bg-transparent border-0 p-0 text-[#1f4fbf] underline cursor-pointer font-medium"
            >
              {signup ? 'Sign in' : 'Create account'}
            </button>
          </div>
        )}
      </main>
    </div>
  );
}
