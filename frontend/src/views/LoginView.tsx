import { useState } from 'react';
import { Shield, Lock, KeyRound, ArrowRight, RotateCw, Sparkles, CheckCircle2 } from 'lucide-react';

interface LoginViewProps {
  onLogin: (operatorEmail: string) => void;
}

export default function LoginView({ onLogin }: LoginViewProps) {
  const [flipped, setFlipped] = useState(false);
  const [email, setEmail] = useState('saranteja@leashguard.dev');
  const [passcode, setPasscode] = useState('••••••••••••');
  const [sessionToken, setSessionToken] = useState('lg_zero_trust_demo_2026');
  const [authenticating, setAuthenticating] = useState(false);
  const [tilt, setTilt] = useState({ rx: 0, ry: 0 });

  function handleMouseMove(e: React.MouseEvent<HTMLDivElement>) {
    if (flipped || authenticating) return;
    const rect = e.currentTarget.getBoundingClientRect();
    const px = (e.clientX - rect.left) / rect.width - 0.5;
    const py = (e.clientY - rect.top) / rect.height - 0.5;
    setTilt({ rx: Number((-py * 8).toFixed(2)), ry: Number((px * 8).toFixed(2)) });
  }

  function resetTilt() {
    setTilt({ rx: 0, ry: 0 });
  }

  function completeLogin(targetEmail: string) {
    if (authenticating) return;
    setAuthenticating(true);
    window.setTimeout(() => {
      onLogin(targetEmail.trim() || 'operator@leashguard.dev');
    }, 320);
  }

  return (
    <div className="min-h-screen bg-arctic-shell bg-arctic-grid text-white flex items-center justify-center p-4 relative overflow-hidden">
      <div className="pointer-events-none absolute -top-32 -left-32 w-96 h-96 rounded-full bg-arctic-accent/25 blur-3xl" />
      <div className="pointer-events-none absolute -bottom-32 -right-32 w-96 h-96 rounded-full bg-arctic-highlight/20 blur-3xl" />

      <div className="w-full max-w-md space-y-6 relative z-10 animate-fade-slide">
        <div className="text-center space-y-2">
          <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-slate-900/90 border border-slate-700 text-xs font-medium text-cyan-300">
            <Sparkles className="w-3.5 h-3.5 text-arctic-highlight" />
            <span>Arctic Zero-Trust Gate</span>
          </div>
          <div className="flex items-center justify-center gap-2.5">
            <Shield className="w-7 h-7 text-arctic-highlight" />
            <h1 className="text-2xl font-bold tracking-tight">LeashGuard Console</h1>
          </div>
          <p className="text-xs text-slate-400">
            Authenticate operator identity before compiling Intent Contracts.
          </p>
        </div>

        <div
          className="perspective-1200"
          onMouseMove={handleMouseMove}
          onMouseLeave={resetTilt}
        >
          <div
            style={{
              transform: authenticating
                ? 'rotateY(90deg) scale(0.95)'
                : flipped
                  ? 'rotateY(180deg)'
                  : `rotateX(${tilt.rx}deg) rotateY(${tilt.ry}deg)`,
            }}
            className="relative w-full min-h-[370px] preserve-3d transition-transform duration-500 ease-out"
          >
            {/* Front Face: Operator Sign In */}
            <form
              onSubmit={(e) => {
                e.preventDefault();
                completeLogin(email);
              }}
              className="absolute inset-0 backface-hidden rounded-2xl bg-slate-900/95 border border-slate-700/80 p-6 shadow-2xl flex flex-col justify-between"
            >
              <div className="space-y-4">
                <div className="flex items-center justify-between">
                  <span className="text-sm font-semibold text-white flex items-center gap-2">
                    <Lock className="w-4 h-4 text-arctic-highlight" />
                    Operator Sign In
                  </span>
                  <button
                    type="button"
                    onClick={() => {
                      resetTilt();
                      setFlipped(true);
                    }}
                    className="inline-flex items-center gap-1 text-xs text-cyan-300 hover:text-cyan-200 transition-colors"
                  >
                    <RotateCw className="w-3.5 h-3.5" />
                    Use Session Token
                  </button>
                </div>

                <label className="block space-y-1">
                  <span className="text-xs font-medium text-slate-300">Operator Email</span>
                  <input
                    type="email"
                    required
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="operator@leashguard.dev"
                    className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-sm text-white focus:outline-none focus:ring-2 focus:ring-arctic-highlight"
                  />
                </label>

                <label className="block space-y-1">
                  <span className="text-xs font-medium text-slate-300">Passcode</span>
                  <input
                    type="password"
                    required
                    value={passcode}
                    onChange={(e) => setPasscode(e.target.value)}
                    placeholder="Enter passcode"
                    className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-sm text-white focus:outline-none focus:ring-2 focus:ring-arctic-highlight"
                  />
                </label>
              </div>

              <div className="space-y-2.5 pt-4">
                <button
                  type="submit"
                  disabled={authenticating}
                  className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-lg text-sm font-semibold bg-arctic-accent hover:bg-arctic-highlight text-white disabled:opacity-50 transition-colors"
                >
                  {authenticating ? 'Unlocking Console...' : 'Enter Console'}
                  <ArrowRight className="w-4 h-4" />
                </button>
                <p className="text-[11px] text-center text-slate-400">
                  Trusted session identity binds invariant I1 on all Intent Contracts.
                </p>
              </div>
            </form>

            {/* Back Face: Zero-Trust Session Token */}
            <form
              onSubmit={(e) => {
                e.preventDefault();
                completeLogin('judge-session@leashguard.dev');
              }}
              className="absolute inset-0 backface-hidden rotate-y-180 rounded-2xl bg-slate-900/95 border border-arctic-accent/60 p-6 shadow-2xl flex flex-col justify-between"
            >
              <div className="space-y-4">
                <div className="flex items-center justify-between">
                  <span className="text-sm font-semibold text-white flex items-center gap-2">
                    <KeyRound className="w-4 h-4 text-cyan-300" />
                    Zero-Trust Token
                  </span>
                  <button
                    type="button"
                    onClick={() => setFlipped(false)}
                    className="inline-flex items-center gap-1 text-xs text-cyan-300 hover:text-cyan-200 transition-colors"
                  >
                    <RotateCw className="w-3.5 h-3.5" />
                    Back to Sign In
                  </button>
                </div>

                <label className="block space-y-1">
                  <span className="text-xs font-medium text-slate-300">Signed Judge / Demo Token</span>
                  <input
                    type="text"
                    required
                    value={sessionToken}
                    onChange={(e) => setSessionToken(e.target.value)}
                    className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs font-mono text-cyan-200 focus:outline-none focus:ring-2 focus:ring-arctic-highlight"
                  />
                </label>

                <div className="rounded-lg bg-slate-950/80 border border-slate-800 p-3 text-xs text-slate-300 space-y-1.5">
                  <div className="flex items-center gap-1.5 text-emerald-300 font-medium">
                    <CheckCircle2 className="w-3.5 h-3.5" />
                    <span>Hardware-isolated demo session ready</span>
                  </div>
                  <p className="text-slate-400 leading-relaxed">
                    Grants immediate access to Contract compilation, Judge Sandbox, and Benchmarks.
                  </p>
                </div>
              </div>

              <button
                type="submit"
                disabled={authenticating}
                className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-lg text-sm font-semibold bg-semantic-allow hover:opacity-90 text-white disabled:opacity-50 transition-opacity"
              >
                {authenticating ? 'Verifying Token...' : 'Verify & Enter Console'}
                <ArrowRight className="w-4 h-4" />
              </button>
            </form>
          </div>
        </div>
      </div>
    </div>
  );
}
